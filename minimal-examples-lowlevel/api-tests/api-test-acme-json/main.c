/*
 * lws-api-test-acme-json
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 * Note: CC0 1.0 Universal Public Domain Dedication
 *
 * Runs the ACME client plugin's parsers for the ACME server's JSON (see
 * plugins/protocol_lws_acme_client/acme-json.c) on canned responses in the
 * shapes Let's Encrypt answers with, fed both in one piece and a byte at a
 * time, as they can arrive over http, and checks what each one picks out.
 *
 * Covered behaviours:
 *
 *  - the directory's urls are found among members we don't care about
 *  - an order gives its status, authorization and finalize urls
 *  - an authz with several challenges takes up the one of the type the
 *    cert is configured for, dns-01 or http-01, and its url and token
 *  - the answer to starting that challenge is accepted for either type...
 *    it once insisted on http-01, failing every dns-01 acquisition
 *  - ...but an answer about a different type of challenge is refused
 *  - an error body's detail is kept
 *  - a failed challenge, fetched for the CA's reason after the order went
 *    invalid, gives its status and its error's detail whole... the detail
 *    was once kept in 64 bytes, and nothing asked for it anyway
 *  - a challenge token that is not base64url is refused, but only for the
 *    challenge we take up
 *
 * It also runs the plugin's framing of the root daemon's answers on the IPC
 * stream, fed in one read and a byte at a time:
 *
 *  - two answers arriving in one read are two answers... they were once
 *    counted as one, leaving a save forever outstanding
 *  - a line sent to every client ("cert_status") answers nothing of ours
 *  - a refusal with no "req" (eg, authentication failed) is told apart
 *  - a validity answer gives its days, and a refused save that stores the
 *    cert is flagged
 *  - for a cert whose key its client holds: a validity answer says whether
 *    the client's CSR is waiting and whether a reissue was asked for, also
 *    when the cert itself could not be read; the CSR's answer is told apart;
 *    noting the CSR as issued is a save the acquisition needs, leaving a
 *    reissue for the client is not; and a CSR is taken from its answer only
 *    if it is base64url and no bigger than the finalize can carry
 *  - an answer to get_auth_key is told apart
 *  - an overlong line is dropped without losing the line after it
 *
 * The account key the daemon hands back in its answer to get_auth_key:
 *
 *  - a P-256 private JWK, sent the way the daemon sends it (base64url in
 *    "jwk"), is imported whole, private part and all
 *  - an answer without it, or with something that is not a JWK, is refused
 *
 * And the collector for the issued cert's PEM body, fed in one read and a
 * byte at a time:
 *
 *  - a three-cert chain larger than 4KiB is kept whole... it was once
 *    collected into a 4096-byte buffer, and Let's Encrypt's fullchain
 *    silently lost its tail
 *  - the leaf is the first cert in it, up to and including its END line
 *  - a body with no complete cert has no leaf
 *  - a body over ACME_CERT_CHAIN_MAX is refused, keeping what came before
 *
 * And which name a dns-01 challenge is about, given the zone whose directory
 * holds the cert (see acme-dns-name.c):
 *
 *  - a cert for a name in the zone is about that name, and its TXT goes in
 *    the zone... the challenge for dist.example.com once looked for a zone
 *    and directory of its own, and its save was refused
 *  - a wildcard's challenge is about the name under it
 *  - names given absolute, or in another case, are still in the zone
 *  - a name outside the zone, a name that only ends with the zone's text,
 *    an empty label, or a name too long for the buffer, are refused
 */

#include <libwebsockets.h>

#include <string.h>
#include <stdlib.h>

#include "private-acme-client.h"

#define AJT_LE "https://acme-v02.api.letsencrypt.org/acme/"

static const char *ajt_dir =
	"{\n"
	"  \"S0mEraNd0mK3y\": \"https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417\",\n"
	"  \"keyChange\": \"" AJT_LE "key-change\",\n"
	"  \"meta\": {\n"
	"    \"caaIdentities\": [\n      \"letsencrypt.org\"\n    ],\n"
	"    \"profiles\": {\n"
	"      \"classic\": \"https://letsencrypt.org/docs/profiles#classic\",\n"
	"      \"shortlived\": \"https://letsencrypt.org/docs/profiles#shortlived\"\n"
	"    },\n"
	"    \"termsOfService\": \"https://letsencrypt.org/documents/LE-SA-v1.5-February-24-2025.pdf\",\n"
	"    \"website\": \"https://letsencrypt.org\"\n"
	"  },\n"
	"  \"newAccount\": \"" AJT_LE "new-acct\",\n"
	"  \"newNonce\": \"" AJT_LE "new-nonce\",\n"
	"  \"newOrder\": \"" AJT_LE "new-order\",\n"
	"  \"renewalInfo\": \"https://acme-v02.api.letsencrypt.org/draft-ietf-acme-ari-03/renewalInfo\",\n"
	"  \"revokeCert\": \"" AJT_LE "revoke-cert\"\n"
	"}";

static const char *ajt_order =
	"{\n"
	"  \"status\": \"pending\",\n"
	"  \"expires\": \"2026-10-07T15:42:10Z\",\n"
	"  \"identifiers\": [\n"
	"    {\n      \"type\": \"dns\",\n      \"value\": \"npro.rs\"\n    }\n"
	"  ],\n"
	"  \"profile\": \"classic\",\n"
	"  \"authorizations\": [\n"
	"    \"" AJT_LE "authz/3809481706/790409035666\"\n"
	"  ],\n"
	"  \"finalize\": \"" AJT_LE "finalize/3809481706/452829000123\"\n"
	"}";

static const char *ajt_authz =
	"{\n"
	"  \"identifier\": {\n    \"type\": \"dns\",\n    \"value\": \"npro.rs\"\n  },\n"
	"  \"status\": \"pending\",\n"
	"  \"expires\": \"2026-10-07T15:42:10Z\",\n"
	"  \"challenges\": [\n"
	"    {\n"
	"      \"type\": \"http-01\",\n"
	"      \"url\": \"" AJT_LE "chall/3809481706/790409035666/XrNd8A\",\n"
	"      \"status\": \"pending\",\n"
	"      \"token\": \"http01-token-mBnq0x7GkQ\"\n"
	"    },\n"
	"    {\n"
	"      \"type\": \"dns-01\",\n"
	"      \"url\": \"" AJT_LE "chall/3809481706/790409035666/dLFlkw\",\n"
	"      \"status\": \"pending\",\n"
	"      \"token\": \"Ub6D315kflFKV8LXKceqovfdGeC0hvGNxO-zf9J9GkI\"\n"
	"    },\n"
	"    {\n"
	"      \"type\": \"tls-alpn-01\",\n"
	"      \"url\": \"" AJT_LE "chall/3809481706/790409035666/Qm5wKw\",\n"
	"      \"status\": \"pending\",\n"
	"      \"token\": \"alpn-token-Zp3Lr9\"\n"
	"    }\n"
	"  ]\n"
	"}";

/* exactly what LE answered to starting the dns-01 challenge */
static const char *ajt_chac_dns =
	"{\n"
	"  \"type\": \"dns-01\",\n"
	"  \"url\": \"" AJT_LE "chall/3809481706/790409035666/dLFlkw\",\n"
	"  \"status\": \"pending\",\n"
	"  \"token\": \"Ub6D315kflFKV8LXKceqovfdGeC0hvGNxO-zf9J9GkI\"\n"
	"}";

static const char *ajt_chac_http =
	"{\n"
	"  \"type\": \"http-01\",\n"
	"  \"url\": \"" AJT_LE "chall/3809481706/790409035666/XrNd8A\",\n"
	"  \"status\": \"pending\",\n"
	"  \"token\": \"http01-token-mBnq0x7GkQ\"\n"
	"}";

static const char *ajt_authz_error =
	"{\n"
	"  \"type\": \"urn:ietf:params:acme:error:unauthorized\",\n"
	"  \"detail\": \"Account is not authorized\",\n"
	"  \"status\": 403\n"
	"}";

/* the shape of a CSR as its client sends it: the base64url of its DER */

#define AJT_CSR "MIHxMIGYAgEAMBIxEDAOBgNVBAMMB25wcm8ucnMwWTATBgcqhkjOPQIBBggq" \
		"hkjOPQMBBwNCAAQ_x-9Zr7"

/*
 * The daemon's answers to a cert fetch saved over IPC, with a line for every
 * client in between, then the answer to an aging check, the answers about a
 * cert whose key its client holds, and a refusal
 */

static const char *ajt_ipc_lines =
	"{\"req\":\"save_cert\",\"status\":\"ok\"}\n"
	"{\"req\":\"save_key\",\"status\":\"error\",\"msg\":\"Could not open file for writing\"}\n"
	"{\"req\":\"cert_status\",\"subdomain\":\"www.npro.rs\",\"port\":443,\"status\":\"ok\",\"msg\":\"\",\"local_msg\":\"\",\"issuer\":\"R11\"}\n"
	"{\"req\":\"save_cert\",\"status\":\"ok\"}\n"
	"{\"req\":\"get_cert_validity\",\"status\":\"ok\",\"days_left\":4,\"total_days\":6}\n"
	"{\"req\":\"get_auth_key\",\"status\":\"error\",\"none\":true,\"msg\":\"No account key\"}\n"
	"{\"req\":\"get_cert_validity\",\"status\":\"ok\",\"days_left\":5,\"total_days\":6,\"csr_waiting\":true,\"renew\":false}\n"
	"{\"req\":\"get_cert_validity\",\"status\":\"ok\",\"days_left\":5,\"total_days\":6,\"csr_waiting\":false,\"renew\":true}\n"
	"{\"req\":\"get_cert_validity\",\"status\":\"error\",\"msg\":\"Could not read certificate\",\"csr_waiting\":true,\"renew\":false}\n"
	"{\"req\":\"get_csr\",\"status\":\"ok\",\"csr\":\"" AJT_CSR "\"}\n"
	"{\"req\":\"get_csr\",\"status\":\"error\",\"none\":true,\"msg\":\"No CSR waiting\"}\n"
	"{\"req\":\"csr_issued\",\"status\":\"error\",\"msg\":\"Unable to rename into place\"}\n"
	"{\"req\":\"csr_issued\",\"status\":\"ok\"}\n"
	"{\"req\":\"csr_issued\",\"status\":\"ok\",\"superseded\":true}\n"
	"{\"req\":\"csr_renew\",\"status\":\"ok\"}\n"
	"{\"status\":\"error\",\"msg\":\"Authentication Failed\"}\n";

/*
 * type, days left, total days, ok, stores the cert, CSR waiting, renew,
 * superseded
 */

static const struct acme_ipc_reply ajt_ipc_want[] = {
	{ ACME_IPC_LINE_SAVE,		0, 0, 1, 1, 0, 0, 0 },
	{ ACME_IPC_LINE_SAVE,		0, 0, 0, 1, 0, 0, 0 },
	{ ACME_IPC_LINE_UNRELATED,	0, 0, 1, 0, 0, 0, 0 },
	{ ACME_IPC_LINE_SAVE,		0, 0, 1, 1, 0, 0, 0 },
	{ ACME_IPC_LINE_VALIDITY,	4, 6, 1, 0, 0, 0, 0 },
	{ ACME_IPC_LINE_AUTH_KEY,	0, 0, 0, 0, 0, 0, 0 },
	{ ACME_IPC_LINE_VALIDITY,	5, 6, 1, 0, 1, 0, 0 },
	{ ACME_IPC_LINE_VALIDITY,	5, 6, 1, 0, 0, 1, 0 },
	{ ACME_IPC_LINE_VALIDITY,	0, 0, 0, 0, 1, 0, 0 },
	{ ACME_IPC_LINE_CSR,		0, 0, 1, 0, 0, 0, 0 },
	{ ACME_IPC_LINE_CSR,		0, 0, 0, 0, 0, 0, 0 },
	{ ACME_IPC_LINE_SAVE,		0, 0, 0, 1, 0, 0, 0 },
	{ ACME_IPC_LINE_SAVE,		0, 0, 1, 1, 0, 0, 0 },
	{ ACME_IPC_LINE_SAVE,		0, 0, 1, 1, 0, 0, 1 },
	{ ACME_IPC_LINE_SAVE,		0, 0, 1, 0, 0, 0, 0 },
	{ ACME_IPC_LINE_REFUSED,	0, 0, 0, 0, 0, 0, 0 },
};

struct ajt_ipc_got {
	struct acme_ipc_reply	r[LWS_ARRAY_SIZE(ajt_ipc_want) + 1];
	size_t			count;
};

/* a dns-01 challenge the CA could not validate, as it answers a fetch of it */

#define AJT_REASON "During secondary validation: Incorrect TXT record " \
	"\\\"r7mw1lv3gqzR8vYQm0q9Zx8kq4hVnB2wQb2T0QyXzF0\\\" found at " \
	"_acme-challenge.npro.rs"

static const char *ajt_chac_invalid =
	"{\n"
	"  \"type\": \"dns-01\",\n"
	"  \"url\": \"" AJT_LE "chall/3871165087/800702818627/HRf5UQ\",\n"
	"  \"status\": \"invalid\",\n"
	"  \"validated\": \"2026-10-16T11:13:13Z\",\n"
	"  \"error\": {\n"
	"    \"type\": \"urn:ietf:params:acme:error:unauthorized\",\n"
	"    \"detail\": \"" AJT_REASON "\",\n"
	"    \"status\": 403\n"
	"  },\n"
	"  \"token\": \"Ub6D315kflFKV8LXKceqovfdGeC0hvGNxO-zf9J9GkI\"\n"
	"}";

/* the http-01 challenge's token is not base64url */

static const char *ajt_authz_bad_token =
	"{\n"
	"  \"identifier\": {\n    \"type\": \"dns\",\n    \"value\": \"npro.rs\"\n  },\n"
	"  \"status\": \"pending\",\n"
	"  \"challenges\": [\n"
	"    {\n"
	"      \"type\": \"http-01\",\n"
	"      \"url\": \"" AJT_LE "chall/3809481706/790409035666/XrNd8A\",\n"
	"      \"status\": \"pending\",\n"
	"      \"token\": \"not a token\"\n"
	"    },\n"
	"    {\n"
	"      \"type\": \"dns-01\",\n"
	"      \"url\": \"" AJT_LE "chall/3809481706/790409035666/dLFlkw\",\n"
	"      \"status\": \"pending\",\n"
	"      \"token\": \"Ub6D315kflFKV8LXKceqovfdGeC0hvGNxO-zf9J9GkI\"\n"
	"    }\n"
	"  ]\n"
	"}";

static struct per_vhost_data__lws_acme_client vhd;
static struct lws_acme_cert_config cert;
static struct acme_connection ac;
static int fails, oks;

/*
 * Parse json with one of the plugin's parsers, in one piece or a byte at a
 * time.  Returns what lejp_parse() last said: >= 0 for a complete parse.
 */

static int
ajt_parse(lejp_callback cb, void *user, const char * const *paths,
	  unsigned char count_paths, const char *json, int bytewise)
{
	struct lejp_ctx ctx;
	size_t n, len = strlen(json);
	int m = LEJP_CONTINUE;

	lejp_construct(&ctx, cb, user, paths, count_paths);

	if (!bytewise)
		m = lejp_parse(&ctx, (const uint8_t *)json, (int)len);
	else
		for (n = 0; n < len && m == LEJP_CONTINUE; n++)
			m = lejp_parse(&ctx, (const uint8_t *)json + n, 1);

	lejp_destruct(&ctx);

	return m;
}

static int
ajt_expect(const char *what, int bytewise, const char *got, const char *want)
{
	if (!strcmp(got, want))
		return 0;

	lwsl_err("%s (%s): got '%s', want '%s'\n", what,
		 bytewise ? "bytewise" : "whole", got, want);

	return 1;
}

static int
ajt_directory(int bw)
{
	int bad = 0;

	memset(&ac, 0, sizeof(ac));
	if (ajt_parse(acme_cb_dir, &vhd, acme_jdir_tok,
		      LWS_ARRAY_SIZE(acme_jdir_tok), ajt_dir, bw) < 0) {
		lwsl_err("directory (%d): parse failed\n", bw);
		return 1;
	}

	bad |= ajt_expect("newAccount", bw, ac.urls[JAD_NEW_ACCOUNT_URL],
			  AJT_LE "new-acct");
	bad |= ajt_expect("newNonce", bw, ac.urls[JAD_NEW_NONCE_URL],
			  AJT_LE "new-nonce");
	bad |= ajt_expect("newOrder", bw, ac.urls[JAD_NEW_ORDER_URL],
			  AJT_LE "new-order");
	bad |= ajt_expect("termsOfService", bw, ac.urls[JAD_TOS_URL],
			  "https://letsencrypt.org/documents/LE-SA-v1.5-February-24-2025.pdf");

	return bad;
}

static int
ajt_order_(int bw)
{
	int bad = 0;

	memset(&ac, 0, sizeof(ac));
	if (ajt_parse(acme_cb_order, &ac, acme_jorder_tok,
		      LWS_ARRAY_SIZE(acme_jorder_tok), ajt_order, bw) < 0) {
		lwsl_err("order (%d): parse failed\n", bw);
		return 1;
	}

	bad |= ajt_expect("order status", bw, ac.status, "pending");
	bad |= ajt_expect("authorizations", bw, ac.authz_url,
			  AJT_LE "authz/3809481706/790409035666");
	bad |= ajt_expect("finalize", bw, ac.finalize_url,
			  AJT_LE "finalize/3809481706/452829000123");

	return bad;
}

/* authz, then starting the challenge it chose, for one challenge type */

static int
ajt_challenge(lws_acme_challenge_type type, int bw)
{
	int dns = type == LWS_ACME_CHALLENGE_TYPE_DNS_01, bad = 0;
	const char *want_type = dns ? "dns-01" : "http-01";

	memset(&ac, 0, sizeof(ac));
	cert.challenge_type = type;

	if (ajt_parse(acme_cb_authz, &vhd, acme_jauthz_tok,
		      LWS_ARRAY_SIZE(acme_jauthz_tok), ajt_authz, bw) < 0) {
		lwsl_err("authz %s (%d): parse failed\n", want_type, bw);
		return 1;
	}

	bad |= ajt_expect("authz chall type", bw, ac.chall_type, want_type);
	bad |= ajt_expect("authz chall url", bw, ac.challenge_uri, dns ?
			  AJT_LE "chall/3809481706/790409035666/dLFlkw" :
			  AJT_LE "chall/3809481706/790409035666/XrNd8A");
	bad |= ajt_expect("authz chall token", bw, ac.chall_token, dns ?
			  "Ub6D315kflFKV8LXKceqovfdGeC0hvGNxO-zf9J9GkI" :
			  "http01-token-mBnq0x7GkQ");

	/* the answer to starting the challenge we took up is accepted... */

	ac.status[0] = '\0';
	if (ajt_parse(acme_cb_chac, &ac, acme_jchac_tok,
		      LWS_ARRAY_SIZE(acme_jchac_tok),
		      dns ? ajt_chac_dns : ajt_chac_http, bw) < 0) {
		lwsl_err("chall answer %s (%d): refused\n", want_type, bw);
		return 1;
	}
	bad |= ajt_expect("chall status", bw, ac.status, "pending");

	/* ...but one about the other type of challenge is not */

	if (ajt_parse(acme_cb_chac, &ac, acme_jchac_tok,
		      LWS_ARRAY_SIZE(acme_jchac_tok),
		      dns ? ajt_chac_http : ajt_chac_dns, bw) !=
						LEJP_REJECT_CALLBACK) {
		lwsl_err("chall answer for the wrong type accepted (%s, %d)\n",
			 want_type, bw);
		bad = 1;
	}

	return bad;
}

static int
ajt_error(int bw)
{
	memset(&ac, 0, sizeof(ac));
	cert.challenge_type = LWS_ACME_CHALLENGE_TYPE_DNS_01;

	if (ajt_parse(acme_cb_authz, &vhd, acme_jauthz_tok,
		      LWS_ARRAY_SIZE(acme_jauthz_tok), ajt_authz_error, bw) < 0) {
		lwsl_err("authz error body (%d): parse failed\n", bw);
		return 1;
	}

	return ajt_expect("error detail", bw, ac.detail,
			  "Account is not authorized") |
	       ajt_expect("error chall token", bw, ac.chall_token, "");
}

static int
ajt_chall_reason(int bw)
{
	int bad = 0;

	memset(&ac, 0, sizeof(ac));
	lws_strncpy(ac.chall_type, "dns-01", sizeof(ac.chall_type));

	if (ajt_parse(acme_cb_chac, &ac, acme_jchac_tok,
		      LWS_ARRAY_SIZE(acme_jchac_tok), ajt_chac_invalid, bw) < 0) {
		lwsl_err("chall reason (%d): parse failed\n", bw);
		return 1;
	}

	bad |= ajt_expect("chall reason status", bw, ac.status, "invalid");
	bad |= ajt_expect("chall reason detail", bw, ac.detail,
			  "During secondary validation: Incorrect TXT record "
			  "\"r7mw1lv3gqzR8vYQm0q9Zx8kq4hVnB2wQb2T0QyXzF0\" "
			  "found at _acme-challenge.npro.rs");

	return bad;
}

/* RFC 7515 A.3's P-256 key */

static const char *ajt_jwk_p256 =
	"{\"kty\":\"EC\",\"crv\":\"P-256\","
	"\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\","
	"\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\","
	"\"d\":\"jpsQnnGQmL-YBIffH1136cLSG9ln6Ur6SAh-fcQ9pXo\"}";

static int
ajt_auth_key(void)
{
	char exp[1024], exp2[1024], b64[1536], line[2048];
	struct lws_jwk jwk, got;
	int el = sizeof(exp), el2 = sizeof(exp2), n, bl, bad = 0;

	memset(&jwk, 0, sizeof(jwk));
	memset(&got, 0, sizeof(got));

	if (lws_jwk_import(&jwk, NULL, NULL, ajt_jwk_p256,
			   strlen(ajt_jwk_p256))) {
		lwsl_err("auth key: unable to import the test key\n");
		return 1;
	}

	/* as the daemon answers */
	n = lws_jwk_export(&jwk, LWSJWKF_EXPORT_PRIVATE | LWSJWKF_EXPORT_NOCRLF,
			   exp, &el);
	bl = n > 0 ? lws_b64_encode_string_url(exp, n, b64, sizeof(b64)) : -1;
	if (bl <= 0) {
		lwsl_err("auth key: unable to export the test key\n");
		lws_jwk_destroy(&jwk);
		return 1;
	}
	n = lws_snprintf(line, sizeof(line), "{\"req\":\"get_auth_key\","
			 "\"status\":\"ok\",\"jwk\":\"%.*s\"}", bl, b64);

	if (acme_ipc_auth_key_import(line, (size_t)n, &got)) {
		lwsl_err("auth key: refused\n");
		bad = 1;
	} else {
		n = lws_jwk_export(&got, LWSJWKF_EXPORT_PRIVATE |
				   LWSJWKF_EXPORT_NOCRLF, exp2, &el2);
		bad |= ajt_expect("auth key", 0, n > 0 ? exp2 : "", exp);
	}
	lws_jwk_destroy(&got);
	lws_jwk_destroy(&jwk);

	n = lws_snprintf(line, sizeof(line), "{\"req\":\"get_auth_key\","
			 "\"status\":\"ok\"}");
	if (!acme_ipc_auth_key_import(line, (size_t)n, &got)) {
		lwsl_err("auth key: accepted without one\n");
		lws_jwk_destroy(&got);
		bad = 1;
	}

	/* "hello world", as base64url */
	n = lws_snprintf(line, sizeof(line), "{\"req\":\"get_auth_key\","
			 "\"status\":\"ok\",\"jwk\":\"aGVsbG8gd29ybGQ\"}");
	if (!acme_ipc_auth_key_import(line, (size_t)n, &got)) {
		lwsl_err("auth key: accepted something that is not a JWK\n");
		lws_jwk_destroy(&got);
		bad = 1;
	}

	return bad;
}

static int
ajt_bad_token(int bw)
{
	int bad = 0;

	/* taking up http-01, its token is refused... */

	memset(&ac, 0, sizeof(ac));
	cert.challenge_type = LWS_ACME_CHALLENGE_TYPE_HTTP_01;
	if (ajt_parse(acme_cb_authz, &vhd, acme_jauthz_tok,
		      LWS_ARRAY_SIZE(acme_jauthz_tok), ajt_authz_bad_token,
		      bw) != LEJP_REJECT_CALLBACK) {
		lwsl_err("bad token (%d): accepted\n", bw);
		bad = 1;
	}
	bad |= ajt_expect("bad token", bw, ac.chall_token, "");

	/* ...but it's nothing to do with us when we take up dns-01 */

	memset(&ac, 0, sizeof(ac));
	cert.challenge_type = LWS_ACME_CHALLENGE_TYPE_DNS_01;
	if (ajt_parse(acme_cb_authz, &vhd, acme_jauthz_tok,
		      LWS_ARRAY_SIZE(acme_jauthz_tok), ajt_authz_bad_token,
		      bw) < 0) {
		lwsl_err("bad token, other type (%d): refused\n", bw);
		return 1;
	}

	return bad | ajt_expect("other token", bw, ac.chall_token,
				"Ub6D315kflFKV8LXKceqovfdGeC0hvGNxO-zf9J9GkI");
}

static int
ajt_ipc_line(void *opaque, const char *line, size_t len)
{
	struct ajt_ipc_got *g = (struct ajt_ipc_got *)opaque;

	if (strlen(line) != len) {
		lwsl_err("ipc line: length %d but NUL at %d\n", (int)len,
			 (int)strlen(line));
		g->count = LWS_ARRAY_SIZE(g->r); /* fails the count check */
		return 1;
	}

	if (g->count < LWS_ARRAY_SIZE(g->r))
		acme_ipc_classify(line, len, &g->r[g->count++]);

	return 0;
}

static int
ajt_ipc(int bw)
{
	struct acme_ipc_rx rx;
	struct ajt_ipc_got g;
	char longline[sizeof(rx.buf) + 64];
	size_t n, len = strlen(ajt_ipc_lines);
	int bad = 0;

	memset(&rx, 0, sizeof(rx));
	memset(&g, 0, sizeof(g));

	/* a line longer than the reassembly buffer, answering nothing */
	memset(longline, 'x', sizeof(longline) - 1);
	longline[sizeof(longline) - 2] = '\n';
	longline[sizeof(longline) - 1] = '\0';
	acme_ipc_rx(&rx, longline, strlen(longline), ajt_ipc_line, &g);

	if (!bw)
		acme_ipc_rx(&rx, ajt_ipc_lines, len, ajt_ipc_line, &g);
	else
		for (n = 0; n < len; n++)
			acme_ipc_rx(&rx, ajt_ipc_lines + n, 1, ajt_ipc_line, &g);

	if (g.count != LWS_ARRAY_SIZE(ajt_ipc_want)) {
		lwsl_err("ipc (%d): %d lines, want %d\n", bw, (int)g.count,
			 (int)LWS_ARRAY_SIZE(ajt_ipc_want));
		return 1;
	}

	for (n = 0; n < g.count; n++) {
		const struct acme_ipc_reply *w = &ajt_ipc_want[n], *r = &g.r[n];

		if (r->type != w->type || r->ok != w->ok ||
		    r->stores_cert != w->stores_cert ||
		    r->days_left != w->days_left ||
		    r->total_days != w->total_days ||
		    r->csr_waiting != w->csr_waiting || r->renew != w->renew ||
		    r->superseded != w->superseded) {
			lwsl_err("ipc (%d): line %d: type %d ok %d cert %d "
				 "days %d/%d csr %d renew %d superseded %d, "
				 "want %d %d %d %d/%d %d %d %d\n", bw, (int)n,
				 r->type, r->ok, r->stores_cert, r->days_left,
				 r->total_days, r->csr_waiting, r->renew,
				 r->superseded,
				 w->type, w->ok, w->stores_cert,
				 w->days_left, w->total_days, w->csr_waiting,
				 w->renew, w->superseded);
			bad = 1;
		}
	}

	return bad;
}

/* the CSR in the daemon's answer to get_csr, or nothing if it isn't one */

static int
ajt_csr_answer(const char *what, const char *csr, size_t csr_len, int usable)
{
	size_t al = csr_len + 64;
	char *line = malloc(al), *got;
	int n, bad = 0;

	if (!line)
		return 1;

	n = lws_snprintf(line, al, "{\"req\":\"get_csr\",\"status\":\"ok\","
			 "\"csr\":\"%.*s\"}", (int)csr_len, csr);
	got = acme_ipc_csr_dup(line, (size_t)n);

	if (!!got != usable) {
		lwsl_err("csr: %s: %s, but it is %susable\n", what,
			 got ? "taken" : "refused", usable ? "" : "not ");
		bad = 1;
	} else if (got && (strlen(got) != csr_len ||
			   memcmp(got, csr, csr_len))) {
		lwsl_err("csr: %s: not what was sent\n", what);
		bad = 1;
	}

	free(got);
	free(line);

	return bad;
}

static int
ajt_csr(void)
{
	char big[ACME_CSR_B64_MAX + 2];
	int bad;

	memset(big, 'A', sizeof(big));

	bad = ajt_csr_answer("a CSR", AJT_CSR, strlen(AJT_CSR), 1);
	bad |= ajt_csr_answer("the biggest", big, ACME_CSR_B64_MAX, 1);
	bad |= ajt_csr_answer("too big", big, ACME_CSR_B64_MAX + 1, 0);
	bad |= ajt_csr_answer("empty", "", 0, 0);
	/* base64, PEM armour, or anything that could leave a JSON string */
	bad |= ajt_csr_answer("base64", "MIHx+MIG/YAg=", 13, 0);
	bad |= ajt_csr_answer("PEM", "-----BEGIN CERTIFICATE REQUEST-----", 35, 0);
	bad |= ajt_csr_answer("escaped", "MIHx\\nMIGY", 10, 0);

	return bad;
}

/*
 * A PEM body in the shape the CA answers the certificate url with: the leaf
 * and two chain certs, 64-char base64 lines, blank lines between them, well
 * over 4KiB in total.  The base64 is not real, the collector does not decode
 * it.
 */
static size_t
ajt_pem_cert(char *p, size_t max, int seed, int lines)
{
	size_t n = 0;
	int i, j;

	n += (size_t)lws_snprintf(p + n, max - n, "-----BEGIN CERTIFICATE-----\n");
	for (i = 0; i < lines; i++) {
		for (j = 0; j < 64 && n < max - 1; j++)
			p[n++] = (char)('A' + ((seed + i * 7 + j) % 26));
		n += (size_t)lws_snprintf(p + n, max - n, "\n");
	}
	n += (size_t)lws_snprintf(p + n, max - n, "-----END CERTIFICATE-----\n");

	return n;
}

static int
ajt_cert(int bw)
{
	static char body[8192];
	struct acme_cert_rx crx;
	size_t len = 0, leaf, n;
	int bad = 0;

	len += ajt_pem_cert(body + len, sizeof(body) - len, 0, 28);
	leaf = len - 1; /* the leaf ends with its END line, not the '\n' */
	len += (size_t)lws_snprintf(body + len, sizeof(body) - len, "\n");
	len += ajt_pem_cert(body + len, sizeof(body) - len, 3, 26);
	len += (size_t)lws_snprintf(body + len, sizeof(body) - len, "\n");
	len += ajt_pem_cert(body + len, sizeof(body) - len, 5, 30);

	if (len <= 4096) {
		lwsl_err("cert: body only %d\n", (int)len);
		return 1;
	}

	memset(&crx, 0, sizeof(crx));

	if (!bw) {
		if (acme_cert_rx_append(&crx, body, len)) {
			lwsl_err("cert: append refused\n");
			return 1;
		}
	} else
		for (n = 0; n < len; n++) {
			if (acme_cert_rx_append(&crx, body + n, 1)) {
				lwsl_err("cert: append refused at %d\n", (int)n);
				acme_cert_rx_free(&crx);
				return 1;
			}
			/* no complete cert yet */
			if (n + 1 < leaf && acme_cert_leaf_len(&crx)) {
				lwsl_err("cert: leaf found at %d\n", (int)n);
				bad = 1;
			}
		}

	if (crx.len != len || !crx.pem || memcmp(crx.pem, body, len) ||
	    crx.pem[len]) {
		lwsl_err("cert (%d): collected %d of %d\n", bw, (int)crx.len,
			 (int)len);
		bad = 1;
	}

	if (acme_cert_leaf_len(&crx) != leaf) {
		lwsl_err("cert (%d): leaf %d, want %d\n", bw,
			 (int)acme_cert_leaf_len(&crx), (int)leaf);
		bad = 1;
	}

	/* fill it to the bound, then one byte more */
	while (crx.len < ACME_CERT_CHAIN_MAX) {
		n = ACME_CERT_CHAIN_MAX - crx.len;
		if (n > len)
			n = len;
		if (acme_cert_rx_append(&crx, body, n)) {
			lwsl_err("cert (%d): refused at %d\n", bw, (int)crx.len);
			bad = 1;
			break;
		}
	}

	if (!acme_cert_rx_append(&crx, "x", 1) ||
	    crx.len != ACME_CERT_CHAIN_MAX || crx.pem[crx.len]) {
		lwsl_err("cert (%d): over the bound, len %d\n", bw,
			 (int)crx.len);
		bad = 1;
	}

	acme_cert_rx_free(&crx);
	if (crx.pem || crx.len || crx.alloc) {
		lwsl_err("cert (%d): not freed\n", bw);
		bad = 1;
	}

	/* nothing collected, or no END line yet: no leaf */
	if (acme_cert_leaf_len(&crx)) {
		lwsl_err("cert (%d): leaf in nothing\n", bw);
		bad = 1;
	}
	acme_cert_rx_append(&crx, body, leaf - 8);
	if (acme_cert_leaf_len(&crx)) {
		lwsl_err("cert (%d): leaf in a partial body\n", bw);
		bad = 1;
	}
	acme_cert_rx_free(&crx);

	return bad;
}

static const struct {
	const char	*zone;
	const char	*cn;
	const char	*want;	/* NULL: refused */
} ajt_dns01_names[] = {
	{ "example.com",	"example.com",		"example.com" },
	{ "example.com",	"dist.example.com",	"dist.example.com" },
	{ "example.com",	"a.b.example.com",	"a.b.example.com" },
	{ "example.com",	"*.example.com",	"example.com" },
	{ "example.com",	"*.dist.example.com",	"dist.example.com" },
	{ "example.com.",	"dist.example.com.",	"dist.example.com" },
	{ "Example.COM",	"dist.example.com",	"dist.example.com" },
	{ "example.com",	"example.org",		NULL },
	{ "example.com",	"badexample.com",	NULL },
	{ "example.com",	".example.com",		NULL },
	{ "example.com",	"com",			NULL },
	{ "",			"example.com",		NULL },
	{ "example.com",	"",			NULL },
};

static int
ajt_dns01_name(void)
{
	char name[64];
	int bad = 0;
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(ajt_dns01_names); n++) {
		const char *want = ajt_dns01_names[n].want;
		int r = acme_dns01_name(ajt_dns01_names[n].zone,
					ajt_dns01_names[n].cn, name,
					sizeof(name));

		if (want ? (r || strcmp(name, want)) : !r) {
			lwsl_err("dns-01 name: '%s' in '%s': %d '%s', want "
				 "'%s'\n", ajt_dns01_names[n].cn,
				 ajt_dns01_names[n].zone, r, r ? "" : name,
				 want ? want : "(refused)");
			bad = 1;
		}
	}

	/* the name and its NUL must fit */
	if (!acme_dns01_name("example.com", "dist.example.com", name, 16) ||
	    acme_dns01_name("example.com", "dist.example.com", name, 17)) {
		lwsl_err("dns-01 name: buffer size not respected\n");
		bad = 1;
	}

	return bad;
}

static void
ajt_result(const char *name, int bad)
{
	if (bad) {
		lwsl_err("%s: FAIL\n", name);
		fails++;
	} else
		oks++;
}

int
main(int argc, const char **argv)
{
	int bw;

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN, NULL);
	lwsl_user("LWS API selftest: ACME client JSON parsing\n");

	vhd.ac = &ac;
	vhd.active_cert = &cert;

	for (bw = 0; bw < 2; bw++) {
		ajt_result("directory", ajt_directory(bw));
		ajt_result("order", ajt_order_(bw));
		ajt_result("dns-01", ajt_challenge(LWS_ACME_CHALLENGE_TYPE_DNS_01, bw));
		ajt_result("http-01", ajt_challenge(LWS_ACME_CHALLENGE_TYPE_HTTP_01, bw));
		ajt_result("error", ajt_error(bw));
		ajt_result("chall reason", ajt_chall_reason(bw));
		ajt_result("bad token", ajt_bad_token(bw));
		ajt_result("ipc", ajt_ipc(bw));
		ajt_result("cert", ajt_cert(bw));
	}
	ajt_result("auth key", ajt_auth_key());
	ajt_result("csr", ajt_csr());
	ajt_result("dns-01 name", ajt_dns01_name());

	lwsl_user("Completed: PASS: %d, FAIL: %d\n", oks, fails);

	return !(oks && !fails);
}
