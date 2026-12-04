/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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
 */

#if !defined (LWS_PLUGIN_STATIC)
#define LWS_DLL
#define LWS_INTERNAL
#endif

#include <libwebsockets.h>

#include <sqlite3.h>
#include <string.h>
#include <time.h>

#include "../lws-auth-feed.h"

/* auth_peer_is_own(): close() for the UDP source-address probe */
#if !defined(WIN32)
#include <unistd.h>
#endif

#define LWS_AUTH_MAX_COOKIE_LEN LWS_SSO_MAX_COOKIE

static const char * const param_names[] = {
	"username",
	"password",
	"totp",
	"csrf_token",
	"client_id",
	"redirect_uri",
	"state",
	"code_challenge",
	"code_challenge_method",
	"grant_type",
	"code",
	"client_secret",
	"code_verifier",
	"service_name",
	"device_code",
	"user_code",
	"email",
	"reset_token",
	"new_password",
	"h"
};

enum enum_param_names {
        EP_USER,
        EP_PASS,
        EP_TOTP,
        EP_CSRF,
        EP_CLIENT_ID,
        EP_REDIRECT_URI,
        EP_STATE,
        EP_CODE_CHALLENGE,
        EP_CODE_CHALLENGE_METHOD,
        EP_GRANT_TYPE,
        EP_CODE,
        EP_CLIENT_SECRET,
        EP_CODE_VERIFIER,
        EP_SERVICE_NAME,
        EP_DEVICE_CODE,
        EP_USER_CODE,
        EP_EMAIL,
        EP_RESET_TOKEN,
        EP_NEW_PASS,
        EP_VERIFY_HASH,
        EP_COUNT
};

/*
 * F-048: worst-case composed cookie *clearing* Set-Cookie (empty value +
 * Expires):  cookie_name (<= 63, vhd cap) + '=' + "; Path=/" (8) +
 * "; Domain=" (9) + cookie_domain (<= 127, vhd cap) + "; Expires=" (10) +
 * RFC 1123 date (29) + "; Max-Age=0" (11) + "; HttpOnly; SameSite=Lax;
 * Secure" (32) + NUL.  The logout / session-destroy paths used to compose
 * these into 256-byte buffers with lws_snprintf, which silently truncated
 * exactly the Expires / Max-Age=0 / HttpOnly / SameSite / Secure tail when
 * cookie_domain approached its 127-byte cap, so the browser never actually
 * cleared the cookie and the empty value was emitted without HttpOnly /
 * Secure.  Composition goes through the fail-closed lws_http_cookie_compose()
 * (F-022 class) and this sizing, matching the login plugin's conversion.
 */
#define AUTH_SERVER_CLEAR_COOKIE_SZ \
	(63 + 1 + 8 + 9 + 127 + 10 + 29 + 11 + 32 + 1)

/*
 * How many clearing Set-Cookies a session teardown emits: the session
 * JWT, the legacy unprefixed auth_csrf and auth_refresh_session, each in its
 * Domain-scoped and its host-only form, and the AUTH_SERVER_CSRF_COOKIE,
 * which only exists host-only.
 */
#define AUTH_SERVER_CLEAR_COOKIES 7

/*
 * The double-submit CSRF cookie.  A browser only stores a __Host- cookie
 * that is Secure, has Path=/ and no Domain, ie, one set by this host for
 * this host alone: a same-site sibling cannot plant or shadow it the way it
 * could a bare "auth_csrf" (G-106).  Only this name is ever read back.
 */
#define AUTH_SERVER_CSRF_COOKIE "__Host-auth_csrf"

/*
 * Room for a whole response header block.
 *
 * It has to hold the status line, content-type and content-length, the
 * no-cache trio, any CSP the mount adds, and then the Set-Cookies.  A single
 * session Set-Cookie carries a JWT and is composed into a buffer of
 * LWS_SSO_MAX_COOKIE, so it alone may be that big; a successful login emits
 * two of them (the session JWT and auth_refresh_session), and a session
 * teardown emits AUTH_SERVER_CLEAR_COOKIES clearing ones.
 *
 * Sizing this block for one cookie guaranteed failure for exactly the
 * responses that emit more than one, and the failure drops the connection
 * with no response at all: the peer sees a closed socket rather than a
 * status, so a successful login is indistinguishable from the network being
 * down.
 */
#define AUTH_SERVER_RESP_HDR_SZ						\
	((2 * LWS_SSO_MAX_COOKIE) +					\
	 (AUTH_SERVER_CLEAR_COOKIES * AUTH_SERVER_CLEAR_COOKIE_SZ) + 1024)

/*
 * How often an idle admin ws re-checks the session it was opened with, so an
 * expiry or a revocation nobody announced still closes it
 */
#define AUTH_ADMIN_WS_RECHECK_US	(10 * LWS_US_PER_SEC)

/*
 * Add one response header, saying exactly what did not fit when it does not.
 * Returns 0 if it was added, 1 if it would not fit (the caller must fail the
 * response: a truncated header block is not recoverable).
 */
static int
auth_add_hdr(struct lws *wsi, const char *name, const char *value,
	     uint8_t **p, uint8_t *end)
{
	if (!lws_add_http_header_by_name(wsi, (const unsigned char *)name,
					 (const unsigned char *)value,
					 (int)strlen(value), p, end))
		return 0;

	lwsl_wsi_err(wsi, "response header '%s' (%d bytes of value) did not "
			  "fit: %d bytes left of a %d byte header block",
		     name, (int)strlen(value), (int)lws_ptr_diff(end, *p),
		     (int)AUTH_SERVER_RESP_HDR_SZ);

	return 1;
}

/*
 * F-048: compose one of the logout / session-destroy *clearing* Set-Cookies
 * (empty value, Expires at epoch, Max-Age=0) into out
 * (AUTH_SERVER_CLEAR_COOKIE_SZ bytes); domain may be NULL / "" for the
 * host-only variant.  On failure out is emptied and the error logged: the
 * caller must skip the cookie rather than emit a truncated attribute tail --
 * a clearing cookie missing its Expires / Max-Age=0 / HttpOnly / SameSite /
 * Secure tail is not actually cleared by the browser, so the session would
 * survive logout on shared machines.
 */
static void
auth_server_clear_cookie(char *out, const char *name, const char *domain,
			 const char *expires)
{
	if (lws_http_cookie_compose(out, AUTH_SERVER_CLEAR_COOKIE_SZ, name,
				    "", domain, 0, expires) < 0) {
		lwsl_err("auth-server: clearing Set-Cookie for %s too "
			 "large for the composed buffer (domain %d)",
			 name, domain ? (int)strlen(domain) : 0);
		out[0] = '\0';
	}
}

struct per_vhost_data__auth_server {
	struct lws_context		*context;
	struct lws_vhost		*vhost;
	const struct lws_protocols	*protocol;
	sqlite3				*db;
	char				db_path[256];
	char				auth_domain[128];
	char				cookie_domain[128];
	char				jwk_path[256];
	char				jwt_alg[16];
	char				cookie_name[64];
	unsigned long long		jwt_validity_secs;
	struct lws_jwk			jwk;
	int				registration_ui;
	char				email_from[128];
	char				email_subject[256];
	char				email_body[1024];
	struct lws_smtpc		*smtp;
	lws_dll2_owner_t		ip_strikes; /* per host, see auth_host_key() */
	/* per account, keyed on the lowercased name: accounts that exist ... */
	lws_dll2_owner_t		user_strikes;
	/* ... and names that do not, which can never evict those */
	lws_dll2_owner_t		nouser_strikes;
	lws_dll2_owner_t		ip_bans;
	/* step 1s of two-step logins, see auth_2fa_pending_add() */
	lws_dll2_owner_t		pending_2fa;

	/*
	 * Token bucket for the PBKDF2 an unauthenticated request can cause, in
	 * thousandths of a run: whatever the spread of hosts and names, the
	 * event loop spends at most kdf_per_sec runs a second in it
	 */
	lws_usec_t			kdf_last;
	unsigned int			kdf_tokens;
	unsigned int			kdf_per_sec;
	/* comma-separated addresses whose X-Forwarded-For we believe */
	char				trusted_proxies[256];
	char				jwks_json[8192];
	char				ui_title[256];
	char				ui_subtitle[256];
	char				ui_new_network[256];
	char				ui_css[256];
	unsigned long long		refresh_token_validity_secs;
	/* absolute session lifetime from the login, see auth_session_end() */
	unsigned long long		max_session_secs;
	unsigned int			auth_log_limit;

	/* lws-auth-feed, enabled by the feed-secret pvo */
	char				feed_secret[LWS_AUTH_FEED_SECRET_MAX + 1];
	struct auth_feed_snap		*feed_snap;
	lws_sorted_usec_list_t		sul_feed;
	/* reaps expired rows, see auth_sweep_expired() */
	lws_sorted_usec_list_t		sul_sweep;
	int				feed_changes;
	int				feed_data_version;
};

typedef struct auth_server_strike {
	lws_dll2_t			list;
	char				ip[64];
	uint64_t			last_strike;
	int				strikes;
} auth_server_strike_t;

/*
 * A two-step login whose first step (the right password, no authenticator
 * code) is waiting for its second, see auth_2fa_pending_add()
 */
typedef struct auth_server_2fa_pending {
	lws_dll2_t			list;
	char				host[64]; /* auth_host_key() */
	char				user[64]; /* auth_account_key() */
	uint64_t			since;
	/* its strike is held here, not yet on the host */
	char				provisional;
} auth_server_2fa_pending_t;

typedef struct auth_server_ban {
	lws_dll2_t			list;
	char				ip[64];
	uint64_t			banned_until;
} auth_server_ban_t;

typedef struct lws_auth_user {
	lws_dll2_t			list;
	uint32_t			uid;
	const char			*username;
	const char			*password_hash;
	const char			*salt;
	const char			*totp_secret;
} lws_auth_user_t;

typedef struct lws_auth_service {
	lws_dll2_t			list;
	uint32_t			service_id;
	const char			*name;
} lws_auth_service_t;

typedef struct lws_auth_grant {
	lws_dll2_t			list;
	uint32_t			grant_id;
	uint32_t			uid;
	uint32_t			service_id;
	uint32_t			grant_level;
} lws_auth_grant_t;

typedef struct lws_auth_registration {
	lws_dll2_t			list;
	const char			*email;
	const char			*password_hash;
	const char			*salt;
	const char			*totp_secret;
	const char			*verify_hash;
	unsigned long long		expires;
} lws_auth_registration_t;

struct per_session_data__auth_server {
	struct lws_spa                  *spa;
	char                            requesting_url[64];
	unsigned int                    http_response_code;
	int                             totp_required;
	struct lws_buflist              *tx_buflist;

	/*
	 * The client address the strikes, bans and audit rows key on, resolved
	 * by auth_client_address() at LWS_CALLBACK_HTTP while the request
	 * headers are certainly attached, so the BODY_COMPLETION handlers do
	 * not depend on them still being there (G-111)
	 */
	char				client_addr[64];

	/*
	 * admin ws only: the session it was authorised with at the upgrade,
	 * since the cookie is gone by the time the ops arrive
	 */
	char				ws_did[128];
	uint64_t			ws_exp;
	uint32_t			ws_uid;
	uint32_t			ws_sec;
};

static const char *schema_init =

	"CREATE TABLE IF NOT EXISTS users ("
	"  uid INTEGER PRIMARY KEY AUTOINCREMENT,"
	"  username VARCHAR UNIQUE,"
	"  password_hash VARCHAR,"
	"  salt VARCHAR,"
	"  totp_secret VARCHAR,"
	"  session_epoch INTEGER DEFAULT 0,"
	"  totp_last INTEGER DEFAULT 0"
	");"
	"CREATE TABLE IF NOT EXISTS services ("
	"  service_id INTEGER PRIMARY KEY AUTOINCREMENT,"
	"  name VARCHAR UNIQUE"
	");"
	"CREATE TABLE IF NOT EXISTS grants ("
	"  grant_id INTEGER PRIMARY KEY AUTOINCREMENT,"
	"  uid INTEGER REFERENCES users(uid),"
	"  service_id INTEGER REFERENCES services(service_id),"
	"  grant_level INTEGER,"
	"  UNIQUE(uid, service_id)"
	");"
	"CREATE TABLE IF NOT EXISTS registrations ("
	"  email TEXT UNIQUE PRIMARY KEY,"
	"  password_hash TEXT,"
	"  salt TEXT,"
	"  totp_secret TEXT,"
	"  verify_hash TEXT,"
	"  expires INTEGER"
	");"
	"CREATE TABLE IF NOT EXISTS bans ("
	"  ip TEXT UNIQUE PRIMARY KEY,"
	"  banned_until INTEGER"
	");"
	"CREATE TABLE IF NOT EXISTS oauth_clients ("
	"  client_id VARCHAR PRIMARY KEY,"
	"  client_secret_hash VARCHAR,"
	"  redirect_uris TEXT,"
	"  name VARCHAR"
	");"
	"CREATE TABLE IF NOT EXISTS oauth_codes ("
	"  code VARCHAR PRIMARY KEY,"
	"  client_id VARCHAR REFERENCES oauth_clients(client_id),"
	"  uid INTEGER REFERENCES users(uid),"
	"  redirect_uri VARCHAR,"
	"  expires INTEGER,"
	"  scope VARCHAR,"
	"  code_challenge VARCHAR,"
	"  code_challenge_method VARCHAR,"
	"  auth_time INTEGER DEFAULT 0"
	");"
	"CREATE INDEX IF NOT EXISTS oauth_codes_uid ON oauth_codes(uid, expires);"
	"CREATE INDEX IF NOT EXISTS oauth_codes_expires ON oauth_codes(expires);"
	"CREATE TABLE IF NOT EXISTS auth_sessions ("
	"  session_id VARCHAR PRIMARY KEY,"
	"  uid INTEGER REFERENCES users(uid),"
	"  expires INTEGER,"
	"  auth_time INTEGER DEFAULT 0"
	");"
	"CREATE INDEX IF NOT EXISTS auth_sessions_uid ON "
						"auth_sessions(uid, expires);"
	"CREATE INDEX IF NOT EXISTS auth_sessions_expires ON "
						"auth_sessions(expires);"
	"CREATE TABLE IF NOT EXISTS auth_log ("
	"  uid INTEGER REFERENCES users(uid),"
	"  issue_time INTEGER,"
	"  ip_address TEXT"
	");"
	"CREATE TABLE IF NOT EXISTS device_codes ("
	"  device_code VARCHAR PRIMARY KEY,"
	"  user_code VARCHAR,"
	"  uid INTEGER,"
	"  expires INTEGER,"
	"  status INTEGER,"
	"  host VARCHAR"
	");"
	"CREATE TABLE IF NOT EXISTS devices ("
	"  device_id VARCHAR PRIMARY KEY,"
	"  uid INTEGER REFERENCES users(uid),"
	"  name VARCHAR,"
	"  created INTEGER"
	");"
	"CREATE TABLE IF NOT EXISTS password_recovery ("
	"  token VARCHAR PRIMARY KEY,"
	"  uid INTEGER REFERENCES users(uid),"
	"  expires INTEGER"
	");"
	"CREATE TABLE IF NOT EXISTS backup_codes ("
	"  code VARCHAR,"
	"  uid INTEGER REFERENCES users(uid),"
	"  used INTEGER DEFAULT 0,"
	"  PRIMARY KEY(code, uid)"
	");";

static int
lws_auth_totp_compute(const char *secret_b32, uint64_t t, uint32_t *code)
{
	uint8_t secret[64], t_bytes[8], hmac_result[LWS_GENHASH_LARGEST];
	struct lws_genhmac_ctx hmac_ctx;
	int secret_len, offset;
	uint32_t u;

	secret_len = lws_b32_decode_string_len(secret_b32, -1, (char *)secret, sizeof(secret));
	if (secret_len <= 0)
		return -1;

	lws_ser_wu64be(t_bytes, t);

	if (lws_genhmac_init(&hmac_ctx, LWS_GENHMAC_TYPE_SHA1, secret,
				(size_t)secret_len))
		return -1;

	if (lws_genhmac_update(&hmac_ctx, t_bytes, 8)) {
		lws_genhmac_destroy(&hmac_ctx, NULL);

		return -1;
	}

	if (lws_genhmac_destroy(&hmac_ctx, hmac_result))
		return -1;

	offset = hmac_result[19] & 0x0f;
	u = lws_ser_ru32be(&hmac_result[offset]) & 0x7fffffff;

	*code = u % 1000000;

	return 0;
}

/*
 * Verify a TOTP code, and on success report *which* counter matched in
 * *matched_t, so the caller can refuse a second use of it (RFC 6238 5.2: the
 * verifier must not accept the same OTP twice).  Without that, a code
 * observed once -- shoulder-surfed, phished through a proxy, or read out of a
 * logged form post -- stayed usable for the whole +-1 window, ~90s.
 */
static int
lws_auth_totp_verify(const char *secret_b32, uint32_t code, uint64_t *matched_t)
{
	uint64_t t = (uint64_t)time(NULL) / 30;
	uint32_t c;
	int i;

	/* check current, previous, and next window to allow for clock drift */
	for (i = -1; i <= 1; i++) {
		uint64_t tt = (uint64_t)((int64_t)t + i);

		if (!lws_auth_totp_compute(secret_b32, tt, &c) && c == code) {
			*matched_t = tt;

			return 0;
		}
	}

	return -1;
}

static int
pbkdf2_sha512(const char *password, const char *salt, int iterations, uint8_t *out_hash)
{
	struct lws_genhmac_ctx ctx;
	uint8_t u[64];
	uint8_t salt_block[256];
	size_t salt_len = strlen(salt);
	int i, j;

	if (salt_len > sizeof(salt_block) - 4) return -1;
	memcpy(salt_block, salt, salt_len);
	salt_block[salt_len] = 0;
	salt_block[salt_len+1] = 0;
	salt_block[salt_len+2] = 0;
	salt_block[salt_len+3] = 1;

	/* U_1 */
	if (lws_genhmac_init(&ctx, LWS_GENHMAC_TYPE_SHA512, (const uint8_t *)password, strlen(password))) return -1;
	if (lws_genhmac_update(&ctx, salt_block, salt_len + 4)) {
		/* a failed update leaves the backend context to free */
		lws_genhmac_destroy(&ctx, NULL);
		return -1;
	}
	if (lws_genhmac_destroy(&ctx, u)) return -1;

	memcpy(out_hash, u, 64);

	for (i = 1; i < iterations; i++) {
		if (lws_genhmac_init(&ctx, LWS_GENHMAC_TYPE_SHA512, (const uint8_t *)password, strlen(password))) return -1;
		if (lws_genhmac_update(&ctx, u, 64)) {
			lws_genhmac_destroy(&ctx, NULL);
			return -1;
		}
		if (lws_genhmac_destroy(&ctx, u)) return -1;
		for (j = 0; j < 64; j++)
			out_hash[j] ^= u[j];
	}
	return 0;
}

/*
 * A session is everything minted from one actual login: the session JWT it
 * returned, and every JWT, authorization code and refresh session renewed
 * from that, or from those, since.  auth_time is when that login happened.
 * Each of them carries it unchanged (the JWT as its "auth_time" claim, the
 * oauth_codes and auth_sessions rows in their auth_time column), and nothing
 * is minted for the session once max-session-secs has passed since it, so a
 * session, captured or not, renews itself only that long and then the user
 * logs in again.  0 for max-session-secs is no limit.
 */

static uint64_t
auth_session_end(const struct per_vhost_data__auth_server *vhd,
		 uint64_t auth_time)
{
	if (!vhd->max_session_secs)
		return UINT64_MAX;

	return auth_time + vhd->max_session_secs;
}

/*
 * How long something minted now for the session that logged in at auth_time
 * may live: life, or less if the session ends sooner.  0 if it has ended, when
 * nothing may be minted for it any more.
 */

static uint64_t
auth_session_life(const struct per_vhost_data__auth_server *vhd,
		  uint64_t auth_time, uint64_t life)
{
	uint64_t now = (uint64_t)time(NULL),
		 end = auth_session_end(vhd, auth_time);

	if (end <= now)
		return 0;

	return end - now < life ? end - now : life;
}

static int
lws_auth_issue_jwt(struct per_vhost_data__auth_server *vhd,
                   const char *username, uint32_t uid, uint64_t auth_time,
                   const char *claims_json,
                   char *out, size_t *out_len)
{
	char temp[2048]; /* scratchpad for JWK/JWS generation */
	uint64_t now = (uint64_t)time(NULL);
	uint64_t life = auth_session_life(vhd, auth_time,
					  vhd->jwt_validity_secs);
	sqlite3_stmt *stmt;
	uint32_t session_epoch = 0;

	if (!life) /* the session ended, see lws_auth_generate_token() */
		return 1;

	if (sqlite3_prepare_v2(vhd->db, "SELECT session_epoch FROM users WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW)
			session_epoch = (uint32_t)sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);
	}

	/* The format string maps directly to the JWS payload */
	int sig_ret = lws_jwt_sign_compact(vhd->context, &vhd->jwk, vhd->jwt_alg,
	                         out, out_len, temp, sizeof(temp),
	                         "{\"iss\":\"%s\",\"pur\":\"" LWS_JWT_AUTH_PURPOSE_SSO
	                         "\",\"sub\":\"%s\",\"uid\":%u,\"sec\":%u,"
	                         "\"iat\":%llu,\"auth_time\":%llu,\"exp\":%llu%s%s}",
	                         vhd->auth_domain, username, uid, session_epoch,
	                         (unsigned long long)now,
	                         (unsigned long long)auth_time,
	                         (unsigned long long)(now + life),
	                         claims_json ? "," : "",
	                         claims_json ? claims_json : "");
	if (sig_ret) {
		lwsl_err("JWT sig failed (%d)\n", sig_ret);
		return sig_ret;
	}

	return 0;
}

static int
lws_auth_issue_device_jwt(struct per_vhost_data__auth_server *vhd,
                          const char *username, uint32_t uid, const char *device_id,
                          const char *claims_json,
                          char *out, size_t *out_len)
{
	char temp[2048];
	uint64_t now = (uint64_t)time(NULL);
	uint64_t exp = now + (10ULL * 365 * 24 * 3600); /* 10 years */
	sqlite3_stmt *stmt;
	uint32_t session_epoch = 0;

	if (sqlite3_prepare_v2(vhd->db, "SELECT session_epoch FROM users WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW)
			session_epoch = (uint32_t)sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);
	}

	int sig_ret = lws_jwt_sign_compact(vhd->context, &vhd->jwk, vhd->jwt_alg,
	                         out, out_len, temp, sizeof(temp),
	                         "{\"iss\":\"%s\",\"pur\":\"" LWS_JWT_AUTH_PURPOSE_SSO
	                         "\",\"sub\":\"%s\",\"uid\":%u,\"sec\":%u,"
	                         "\"did\":\"%s\",\"iat\":%llu,\"auth_time\":%llu,"
	                         "\"exp\":%llu%s%s}",
	                         vhd->auth_domain, username, uid, session_epoch, device_id,
	                         (unsigned long long)now, (unsigned long long)now,
	                         (unsigned long long)exp,
	                         claims_json ? "," : "",
	                         claims_json ? claims_json : "");
	if (sig_ret) {
		lwsl_err("Device JWT sig failed (%d)\n", sig_ret);
		return sig_ret;
	}

	return 0;
}

/*
 * Mint a session JWT for uid, for the session that logged in at auth_time
 * (now, for a login).  Nonzero if it could not be, including when that session
 * is past max-session-secs.
 */
static int
lws_auth_generate_token(struct per_vhost_data__auth_server *vhd,
                        const char *username, uint32_t uid, uint64_t auth_time,
                        const char *peer_ip, char *out, size_t *out_len)
{
	char claims[512];
	char *p = claims;
	char *end = claims + sizeof(claims);
	sqlite3_stmt *stmt;
	const char *query =
		"SELECT s.name, g.grant_level "
		"FROM grants g JOIN services s ON g.service_id = s.service_id "
		"WHERE g.uid = ?";
	int first = 1;

	if (!auth_session_life(vhd, auth_time, vhd->jwt_validity_secs)) {
		lwsl_notice("%s: uid %u: the session that logged in at %llu "
			    "is past max-session-secs, not renewing it\n",
			    __func__, uid, (unsigned long long)auth_time);
		return 1;
	}

	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "\"grants\":{");

	if (sqlite3_prepare_v2(vhd->db, query, -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		while (sqlite3_step(stmt) == SQLITE_ROW) {
			const char *svc_name = (const char *)sqlite3_column_text(stmt, 0);
			int level = sqlite3_column_int(stmt, 1);

			if (!svc_name)
				continue;

			if (!first)
				p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ",");
			first = 0;

			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				"\"%s\":%d", svc_name, level);
		}
		sqlite3_finalize(stmt);
	}

	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "}");

	if (vhd->auth_log_limit > 0 && peer_ip && peer_ip[0]) {
		if (sqlite3_prepare_v2(vhd->db, "INSERT INTO auth_log (uid, issue_time, ip_address) VALUES (?, ?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_int(stmt, 1, (int)uid);
			sqlite3_bind_int64(stmt, 2, (sqlite_int64)time(NULL));
			sqlite3_bind_text(stmt, 3, peer_ip, -1, SQLITE_STATIC);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}

		if (sqlite3_prepare_v2(vhd->db, "DELETE FROM auth_log WHERE uid = ? AND rowid NOT IN (SELECT rowid FROM auth_log WHERE uid = ? ORDER BY issue_time DESC LIMIT ?)", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_int(stmt, 1, (int)uid);
			sqlite3_bind_int(stmt, 2, (int)uid);
			sqlite3_bind_int(stmt, 3, (int)vhd->auth_log_limit);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}
	}

	{
		char pub64[256];
		(void)lws_b64_encode_string((const char *)vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf,
							(int)vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len, pub64, sizeof(pub64));
		lwsl_info("auth_server issue: MATHEMATICAL PROOF -> JWK path loaded from '%s', Public X-Coord length '%d', Base64 X: '%s'\n",
			vhd->jwk_path[0] ? vhd->jwk_path : "NULL!!!", (int)vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len, pub64);
	}

	return lws_auth_issue_jwt(vhd, username, uid, auth_time, claims, out,
				  out_len);
}

static int
lws_auth_generate_device_token(struct per_vhost_data__auth_server *vhd,
                               const char *username, uint32_t uid,
                               const char *device_id, const char *peer_ip,
                               char *out, size_t *out_len)
{
	char claims[512];
	char *p = claims;
	char *end = claims + sizeof(claims);
	sqlite3_stmt *stmt;
	const char *query =
		"SELECT s.name, g.grant_level "
		"FROM grants g JOIN services s ON g.service_id = s.service_id "
		"WHERE g.uid = ?";
	int first = 1;

	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "\"grants\":{");

	if (sqlite3_prepare_v2(vhd->db, query, -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		while (sqlite3_step(stmt) == SQLITE_ROW) {
			const char *svc_name = (const char *)sqlite3_column_text(stmt, 0);
			int level = sqlite3_column_int(stmt, 1);

			if (!svc_name)
				continue;

			if (!first)
				p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ",");
			first = 0;

			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				"\"%s\":%d", svc_name, level);
		}
		sqlite3_finalize(stmt);
	}

	(void)lws_snprintf(p, lws_ptr_diff_size_t(end, p), "}");

	if (vhd->auth_log_limit > 0 && peer_ip && peer_ip[0]) {
		if (sqlite3_prepare_v2(vhd->db, "INSERT INTO auth_log (uid, issue_time, ip_address) VALUES (?, ?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_int(stmt, 1, (int)uid);
			sqlite3_bind_int64(stmt, 2, (sqlite_int64)time(NULL));
			sqlite3_bind_text(stmt, 3, peer_ip, -1, SQLITE_STATIC);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}

		if (sqlite3_prepare_v2(vhd->db, "DELETE FROM auth_log WHERE uid = ? AND rowid NOT IN (SELECT rowid FROM auth_log WHERE uid = ? ORDER BY issue_time DESC LIMIT ?)", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_int(stmt, 1, (int)uid);
			sqlite3_bind_int(stmt, 2, (int)uid);
			sqlite3_bind_int(stmt, 3, (int)vhd->auth_log_limit);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}
	}

	return lws_auth_issue_device_jwt(vhd, username, uid, device_id, claims, out, out_len);
}

static int
lws_auth_check_credentials(struct per_vhost_data__auth_server *vhd,
                           const char *username, const char *password,
                           uint32_t *uid)
{
	sqlite3_stmt *stmt;
	const char *query = "SELECT uid, password_hash, salt FROM users WHERE username = ?";
        const char *stored_hash, *salt;
        uint8_t hash[64]; /* SHA-512 outputs 64 bytes */
	char hex[129]; /* 64 * 2 + 1 */
	int match = -1;

	if (sqlite3_prepare_v2(vhd->db, query, -1, &stmt, NULL) != SQLITE_OK) {
		lwsl_err("CHECK_CREDENTIALS: DB Prepare failed!\n");
		return -1;
	}

	sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) != SQLITE_ROW) {
		/*
		 * Do the same work for an unknown username as for a known one.
		 * Returning here immediately while a real account pays 100000
		 * PBKDF2 rounds is an unambiguous account-existence oracle:
		 * the response is identical either way, but the latency
		 * differs by tens of ms, needing no statistics at all.  The
		 * result is discarded; only the cost matters.
		 */
		uint8_t dummy[64];

		lwsl_notice("CHECK_CREDENTIALS: User '%s' not found in DB\n", username);
		(void)pbkdf2_sha512(password,
				    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				    100000, dummy);
                goto bail;
	}

	*uid = (uint32_t)sqlite3_column_int(stmt, 0);
	stored_hash = (const char *)sqlite3_column_text(stmt, 1);
	salt = (const char *)sqlite3_column_text(stmt, 2);

	// lwsl_notice("CHECK_CREDENTIALS: user='%s'\n", username);

	/* hash the input password with PBKDF2-SHA-512 and salt */
	if (!stored_hash || !salt || pbkdf2_sha512(password, salt, 100000, hash)) {
		lwsl_notice("CHECK_CREDENTIALS: pbkdf2 failed\n");
		goto bail;
	}

	lws_genhash_render(LWS_GENHASH_TYPE_SHA512, hash, hex, sizeof(hex));
	// lwsl_notice("CHECK_CREDENTIALS: Calculated hex='%s' (len %d)\n", hex, (int)strlen(hex));

        if (strlen(stored_hash) == strlen(hex) && !lws_timingsafe_bcmp(stored_hash, hex, (uint32_t)strlen(stored_hash))) {
		// lwsl_notice("CHECK_CREDENTIALS: MATCH OK!\n");
		match = 0;
	} else
		lwsl_notice("CHECK_CREDENTIALS: MISMATCH!\n");

bail:
	sqlite3_finalize(stmt);

	return match;
}

/*
 * Decide whether an address is this server itself.
 *
 * The renewal side channel (and the other server-side API clients, eg
 * lws-oauth2-client's /api/token POST) all originate from lwsws on the same
 * machine as the auth server, so they present one of the machine's own
 * addresses -- or loopback -- as the peer.  Their failures are ours, not an
 * external attacker's: an external user cannot do anything with a banned
 * lwsws egress address except take out every delegated login and renewal
 * from that box for the ban's duration.  So the strike/ban machinery must
 * never act on them.
 *
 * Two tests, either is sufficient:
 *
 *  - the peer is loopback (v4 127/8, ::1, or v4-mapped loopback); or
 *
 *  - the kernel, asked which local source address it would use to reach the
 *    peer, answers with the peer itself.  connect() on an unconnected UDP
 *    socket only installs routing state (no packets are sent), and the
 *    following getsockname() is the source address routing would choose for
 *    that destination.  If source == destination, the peer is one of this
 *    machine's own addresses -- identified without needing to enumerate
 *    them, and correctly whatever transport the original connection arrived
 *    on (h1, h2 or h3; the server-side quic socket is wildcard-bound, so
 *    comparing the wsi's own socket endpoints cannot see this case).
 */
static int
auth_peer_is_own(const char *peer)
{
	lws_sockaddr46 d46, s46;
	lws_sockfd_type fd;
	socklen_t sl;
	int n = 0;

	if (lws_sa46_parse_numeric_address(peer, &d46))
		return 0;

	if (d46.sa4.sin_family == AF_INET) {
		if ((ntohl(d46.sa4.sin_addr.s_addr) & 0xff000000u) == 0x7f000000u)
			return 1;
	}
#if defined(LWS_WITH_IPV6)
	else {
		const uint8_t *a = d46.sa6.sin6_addr.s6_addr;
		static const uint8_t lo6[16] = { [15] = 0x01 };

		/* ::1 */
		if (!memcmp(a, lo6, sizeof(lo6)))
			return 1;

		/* v4-mapped 127/8 */
		if (a[10] == 0xff && a[11] == 0xff && a[12] == 127)
			return 1;
	}
#endif

	fd = socket(d46.sa4.sin_family, SOCK_DGRAM, 0);
#if defined(WIN32)
	if (fd == INVALID_SOCKET)
		return 0;
#else
	if (fd < 0)
		return 0;
#endif

	sl = sizeof(s46);
	if (!connect(fd, sa46_sockaddr(&d46), sa46_socklen(&d46)) &&
	    !getsockname(fd, sa46_sockaddr(&s46), &sl))
		n = !lws_sa46_compare_ads(&s46, &d46);

#if defined(WIN32)
	closesocket(fd);
#else
	close(fd);
#endif

	return n;
}

/*
 * The address the strikes, bans and audit rows are keyed on: the socket peer,
 * unless that peer is one of the operator's trusted reverse proxies, in which
 * case it is the client the proxy says it is forwarding for, the last address
 * in X-Forwarded-For (the one the trusted proxy itself appended; anything
 * before it was supplied by the client or an untrusted hop).  A proxy not in
 * the list is treated as the client it is, so a forged header from an
 * ordinary peer changes nothing.
 *
 * A trusted proxy that sends no X-Forwarded-For at all is speaking for
 * itself: that is the in-process API clients on the auth server's own host,
 * when the operator lists loopback.  But when it does forward for someone,
 * the forwarded address is the only answer: if the last element is not a
 * numeric address, nonzero is returned and the caller must refuse the
 * request.  Falling back to the proxy's own address there let a client
 * choose its key (G-111): loopback, which is never struck, or a remote proxy
 * address shared with every other user.
 *
 * The client controls the length of what precedes the proxy's element, so
 * the header is read whole, at whatever length the request's header table
 * admitted.
 *
 * It reads the request headers, so it can only be used while they are
 * certainly attached: LWS_CALLBACK_HTTP keeps the answer in the pss for the
 * request's later callbacks.
 *
 * Returns 0 with the address in buf, or nonzero if the request must be
 * refused, with buf holding the proxy's address for logging only.
 */
static int
auth_client_address(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		    char *buf, size_t len)
{
	struct lws_tokenize ts;
	lws_sockaddr46 sa46;
	int trusted = 0, n, tl, ret = 1;
	char *xff, *last;

	buf[0] = '\0';
	lws_get_peer_simple(wsi, buf, len);

	if (!vhd || !vhd->trusted_proxies[0])
		return 0;

	lws_tokenize_init(&ts, vhd->trusted_proxies, LWS_TOKENIZE_F_NO_INTEGERS |
			  LWS_TOKENIZE_F_DOT_NONTERM | LWS_TOKENIZE_F_MINUS_NONTERM |
			  LWS_TOKENIZE_F_COLON_NONTERM);
	ts.len = strlen(vhd->trusted_proxies);
	do {
		ts.e = (int8_t)lws_tokenize(&ts);
		if (ts.e == LWS_TOKZE_TOKEN && ts.token_len == strlen(buf) &&
		    !strncmp(ts.token, buf, ts.token_len))
			trusted = 1;
	} while (ts.e > 0 && !trusted);

	if (!trusted)
		return 0;

	if (!lws_hdr_extant(wsi, WSI_TOKEN_X_FORWARDED_FOR))
		/* the proxy's own host, not forwarding for anyone */
		return 0;

	/* bounded by the size of the request's header table */
	tl = lws_hdr_total_length(wsi, WSI_TOKEN_X_FORWARDED_FOR);
	xff = tl > 0 ? malloc((size_t)tl + 1) : NULL;
	if (xff) {
		if (lws_hdr_copy(wsi, xff, tl + 1,
				 WSI_TOKEN_X_FORWARDED_FOR) > 0) {
			last = strrchr(xff, ',');
			last = last ? last + 1 : xff;
			while (*last == ' ' || *last == '\t')
				last++;
			n = (int)strlen(last);
			while (n && (last[n - 1] == ' ' || last[n - 1] == '\t'))
				last[--n] = '\0';

			/*
			 * Only a numeric address that fits our key: never a
			 * name, never anything else
			 */
			if (n && (size_t)n < len &&
			    !lws_sa46_parse_numeric_address(last, &sa46)) {
				lws_strncpy(buf, last, len);
				ret = 0;
			}
		}
		free(xff);
	}

	if (ret)
		lwsl_wsi_notice(wsi, "trusted proxy %s forwarded no usable "
				     "client address (X-Forwarded-For %d bytes)",
				buf, tl);

	return ret;
}

/*
 * Age one strike record.
 *
 * Forgive one strike per 120s elapsed rather than resetting the whole record
 * to zero: a flat reset let an attacker pace guesses at (threshold - 1) per
 * 121s and never accrue a ban, for ever, from one address.  As a leaky bucket
 * any sustained rate above one attempt / 120s still converges on the ban.
 * last_strike advances only by the periods actually consumed, so this is
 * idempotent and safe to call from the read-only lookups too.
 */
static void
auth_strike_decay(auth_server_strike_t *strike, uint64_t now)
{
	uint64_t elapsed, decay;

	if (now <= strike->last_strike)
		return;

	elapsed = now - strike->last_strike;
	if (elapsed < 120)
		return;

	decay = elapsed / 120;
	if (decay >= (uint64_t)strike->strikes) {
		/* fully drained (also the clock-jumped-forward case) */
		strike->strikes = 0;
		strike->last_strike = now;

		return;
	}

	strike->strikes -= (int)decay;
	strike->last_strike += decay * 120;
}

/*
 * The key a client's strikes and bans are kept under, lws_sa46_host_key(): the
 * address for IPv4, but the /64 for IPv6, since that is what one host commands
 * (2^64 source addresses, each of which would otherwise start again at no
 * strikes).  A v4-mapped address is its IPv4 address.  Anything that is not
 * an address is kept as it is: bans stored before they were per /64 carry
 * over through here, and those stored since are already keys.  key must be at
 * least AUTH_HOST_KEY_LEN.
 */
#define AUTH_HOST_KEY_LEN 64

static void
auth_host_key(const char *addr, char *key, size_t len)
{
	lws_sockaddr46 sa46;

	if (lws_sa46_parse_numeric_address(addr, &sa46) ||
	    lws_sa46_host_key(&sa46, key, len))
		lws_strncpy(key, addr, len);
}

static auth_server_strike_t *
auth_strike_find(lws_dll2_owner_t *owner, const char *key)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(owner)) {
		auth_server_strike_t *s = lws_container_of(d,
					auth_server_strike_t, list);

		if (!strcmp(s->ip, key))
			return s;
	} lws_end_foreach_dll(d);

	return NULL;
}

/*
 * Record a strike against key in owner, creating its record if need be, and
 * return the record (NULL on OOM).  Records are kept least recently struck
 * first.
 *
 * When the list already holds max records, a record that has fully decayed
 * makes room first; only if there is none is the least recently struck one
 * dropped.  So a flood of fresh keys can only push out records that were
 * already harmless, or once the flood is bigger than max, the oldest.  max of
 * 0 means the list is bounded some other way.
 */
static auth_server_strike_t *
auth_strike_add(lws_dll2_owner_t *owner, const char *key, unsigned int max)
{
	uint64_t now = (uint64_t)time(NULL);
	auth_server_strike_t *strike = auth_strike_find(owner, key);

	if (strike) {
		auth_strike_decay(strike, now);
		lws_dll2_remove(&strike->list);
	} else {
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
					   lws_dll2_get_head(owner)) {
			auth_server_strike_t *s = lws_container_of(d,
						auth_server_strike_t, list);

			if (!max || lws_dll2_count(owner) < max)
				break;
			auth_strike_decay(s, now);
			if (!s->strikes) {
				lws_dll2_remove(&s->list);
				free(s);
			}
		} lws_end_foreach_dll_safe(d, d1);

		if (max && lws_dll2_count(owner) >= max) {
			auth_server_strike_t *s = lws_container_of(
					lws_dll2_get_head(owner),
					auth_server_strike_t, list);

			lws_dll2_remove(&s->list);
			free(s);
		}

		strike = malloc(sizeof(*strike));
		if (!strike)
			return NULL;
		memset(strike, 0, sizeof(*strike));
		lws_strncpy(strike->ip, key, sizeof(strike->ip));
	}

	lws_dll2_add_tail(&strike->list, owner);
	strike->last_strike = now;
	strike->strikes++;

	return strike;
}

/*
 * Current (decayed) strike count for a client address, without recording
 * one.  Used to apply the limiter *before* expensive work is done on an
 * unauthenticated request.  Addresses that never accrue strikes (our own /
 * loopback, see auth_record_strike()) simply have no record and answer 0.
 */
static void
auth_2fa_pending_expire(struct per_vhost_data__auth_server *vhd);

static int
auth_peer_strikes(struct per_vhost_data__auth_server *vhd, const char *ip)
{
	char key[AUTH_HOST_KEY_LEN];
	auth_server_strike_t *s;

	/* first steps that waited too long for their second count from now */
	auth_2fa_pending_expire(vhd);

	auth_host_key(ip, key, sizeof(key));
	s = auth_strike_find(&vhd->ip_strikes, key);
	if (!s)
		return 0;

	auth_strike_decay(s, (uint64_t)time(NULL));

	return s->strikes;
}

/* the ip_bans list is walked for every inbound request: keep it bounded */
#define AUTH_SERVER_MAX_BANS 512

/*
 * The bans are kept in vhd->ip_bans, soonest to run out first, and the same
 * ones in the bans table, so they outlive a restart.  Both are bounded by
 * AUTH_SERVER_MAX_BANS: a ban the list lets go of, because it ran out or to
 * make room, leaves the table too, or a restart would bring back every ban
 * there ever was.
 */

static auth_server_ban_t *
auth_ban_find(struct per_vhost_data__auth_server *vhd, const char *key)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->ip_bans)) {
		auth_server_ban_t *b = lws_container_of(d, auth_server_ban_t,
							list);

		if (!strcmp(b->ip, key))
			return b;
	} lws_end_foreach_dll(d);

	return NULL;
}

static void
auth_ban_forget(struct per_vhost_data__auth_server *vhd, auth_server_ban_t *b)
{
	sqlite3_stmt *stmt;

	if (sqlite3_prepare_v2(vhd->db, "DELETE FROM bans WHERE ip = ?", -1,
			       &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, b->ip, -1, SQLITE_STATIC);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}

	lws_dll2_remove(&b->list);
	free(b);
}

/* forget the bans that have run out, which are at the head */
static void
auth_bans_expire(struct per_vhost_data__auth_server *vhd, uint64_t now)
{
	struct lws_dll2 *d;

	while ((d = lws_dll2_get_head(&vhd->ip_bans))) {
		auth_server_ban_t *b = lws_container_of(d, auth_server_ban_t,
							list);

		if (now <= b->banned_until)
			break;
		auth_ban_forget(vhd, b);
	}
}

/* hosts with live strikes we remember, see auth_strike_add() */
#define AUTH_SERVER_MAX_HOST_STRIKES 1024
/* names that are not accounts with live strikes we remember */
#define AUTH_SERVER_MAX_NOUSER_STRIKES 256

/*
 * Failures are also counted per account, keyed on the lowercased name, with
 * the same leaky bucket as the address strikes: a guessing campaign spread
 * over many addresses then still runs into a wall at the account.  No ban
 * list here, the count itself is the brake (auth_account_strikes() is read
 * before the KDF), so the worst a known name buys an attacker is keeping
 * that account's logins refused while it keeps trying.
 *
 * Names that are accounts and names that are not are kept apart: the
 * accounts' list is bounded by the number of accounts and never evicts a
 * live record, so failures for made-up names, however many, cannot push a
 * real account's record out and reset its brake (G-108).  The made-up names
 * are still counted and braked the same way, or the brake engaging would
 * tell which names are accounts.
 */
static void
auth_account_key(const char *user, char *key, size_t len)
{
	size_t n = 0;

	while (user[n] && n < len - 1) {
		key[n] = (char)((user[n] >= 'A' && user[n] <= 'Z') ?
					user[n] + ('a' - 'A') : user[n]);
		n++;
	}
	key[n] = '\0';
}

static int
auth_account_strikes(struct per_vhost_data__auth_server *vhd, const char *user)
{
	auth_server_strike_t *s;
	char key[64];

	auth_account_key(user, key, sizeof(key));

	s = auth_strike_find(&vhd->user_strikes, key);
	if (!s)
		s = auth_strike_find(&vhd->nouser_strikes, key);
	if (!s)
		return 0;

	auth_strike_decay(s, (uint64_t)time(NULL));

	return s->strikes;
}

/*
 * A failed password, TOTP or backup code for user; exists says whether user
 * is an account
 */
static void
auth_account_record_strike(struct per_vhost_data__auth_server *vhd,
			   const char *user, int exists)
{
	auth_server_strike_t *strike;
	char key[64];

	auth_account_key(user, key, sizeof(key));

	strike = exists ? auth_strike_add(&vhd->user_strikes, key, 0) :
			  auth_strike_add(&vhd->nouser_strikes, key,
					  AUTH_SERVER_MAX_NOUSER_STRIKES);
	if (strike)
		lwsl_notice("%s: account strike %d\n", __func__,
			    strike->strikes);
}

/*
 * The client a log line names: the address the request is keyed on and,
 * where the connection's peer address stack has more than the transport's
 * own peer in it (eg, the client a trusted front named in a PROXY v2
 * header), every layer of that too, with how far each can be believed.
 * Usually it is just the address.  Returns ip, or buf with the layers.
 */
#if (_LWS_ENABLED_LOGS & (LLL_NOTICE | LLL_WARN))
static const char *
auth_peer_log(struct lws *wsi, const char *ip, char *buf, size_t len)
{
	lws_peer_entry_t e[LWS_PEER_WALK_MAX];
	char desc[LWS_PEER_DESC_LEN];

	if (!wsi || lws_peer_walk(wsi, e, LWS_PEER_WALK_MAX) <= 1)
		return ip;

	lws_snprintf(buf, len, "%s via %s", ip,
		     lws_peer_describe(wsi, desc, sizeof(desc), 0));

	return buf;
}
#endif

/*
 * Strike the host whose auth_host_key() is key, and ban it if that makes five.
 * ip is the address it was struck for, for the log.
 */
static void
auth_host_strike(struct per_vhost_data__auth_server *vhd, struct lws *wsi,
		 const char *ip, const char *key)
{
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	char plog[LWS_PEER_DESC_LEN + 64];
#endif
	auth_server_strike_t *strike;
	uint64_t now = (uint64_t)time(NULL);
	int strikes;

	(void)wsi; /* only for the log */
	(void)ip;

	strike = auth_strike_add(&vhd->ip_strikes, key,
				 AUTH_SERVER_MAX_HOST_STRIKES);
	if (!strike)
		return;
	strikes = strike->strikes;

	lwsl_notice("%s: %s (%s) recorded strike %d\n", __func__,
		    auth_peer_log(wsi, ip, plog, sizeof(plog)), key, strikes);

	if (strikes >= 5) {
		auth_server_ban_t *ban = NULL;
		sqlite3_stmt *stmt;

		lwsl_warn("%s: Banning %s due to heavy abuse\n", __func__, key);

		/*
		 * Exactly one entry per host, and a hard ceiling on the
		 * list: it is walked linearly for every inbound HTTP request,
		 * so appending a fresh entry on every re-ban (and never
		 * sweeping) let a distributed attacker set our resident memory
		 * and our per-request CPU cost.  Every ban is for the same
		 * time, so a new or renewed one goes at the tail, and the one
		 * at the head, that runs out soonest, makes room.
		 */
		auth_bans_expire(vhd, now);

		ban = auth_ban_find(vhd, key);
		if (ban)
			lws_dll2_remove(&ban->list);
		else {
			if (lws_dll2_count(&vhd->ip_bans) >=
						AUTH_SERVER_MAX_BANS)
				auth_ban_forget(vhd, lws_container_of(
					lws_dll2_get_head(&vhd->ip_bans),
					auth_server_ban_t, list));

			ban = malloc(sizeof(*ban));
			if (!ban)
				return;
			memset(ban, 0, sizeof(*ban));
			lws_strncpy(ban->ip, key, sizeof(ban->ip));
		}
		lws_dll2_add_tail(&ban->list, &vhd->ip_bans);

		ban->banned_until = now + (24 * 3600); /* 24 hours */

		if (sqlite3_prepare_v2(vhd->db, "INSERT OR REPLACE INTO bans (ip, banned_until) VALUES (?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_text(stmt, 1, key, -1, SQLITE_STATIC);
			sqlite3_bind_int64(stmt, 2, (sqlite_int64)ban->banned_until);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}

		/* wipe strikes so future lookups are clean */
		lws_dll2_remove(&strike->list);
		free(strike);
	}
}

static void
auth_record_strike(struct per_vhost_data__auth_server *vhd, struct lws *wsi,
		   const char *ip)
{
	char key[AUTH_HOST_KEY_LEN];

	/*
	 * Never accrue strikes against this server's own addresses: the
	 * in-process API clients (renewal side channel, /api/token fetch)
	 * present them, and their failures are ours, not an attacker's.
	 * Banning them would only block our own delegated logins.
	 */
	if (auth_peer_is_own(ip)) {
		lwsl_info("%s: strike from own/loopback address %s ignored\n",
			  __func__, ip);
		return;
	}

	/* first steps that waited too long count before this one */
	auth_2fa_pending_expire(vhd);

	auth_host_key(ip, key, sizeof(key));
	auth_host_strike(vhd, wsi, ip, key);
}

/*
 * The account named user proved itself (a completed login, or a password
 * reset from its mailed link): forgive its failures.  Only the account's: the
 * host's strikes stay to decay, since one host may hold any number of
 * accounts, and clearing them on its own success let it interleave a login to
 * an account of its own between guesses at others and never be braked
 * (G-137).
 */
static void
auth_account_clear_strikes(struct per_vhost_data__auth_server *vhd,
			   const char *user)
{
	auth_server_strike_t *s;
	char key[64];

	auth_account_key(user, key, sizeof(key));
	s = auth_strike_find(&vhd->user_strikes, key);
	if (s) {
		lws_dll2_remove(&s->list);
		free(s);
	}
}

/*
 * Two-step logins.  The first step of the stock UI's second factor flow, the
 * right password without the authenticator code, spends a KDF token without
 * completing a login, so it costs its host a strike (G-138).  But when the
 * second step then completes the login, that strike must not have counted
 * (G-223), or a few people logging in with a second factor from one host or
 * /64 (an office, a NAT) brake and then ban it among themselves: their first
 * steps waiting for their second ones would even refuse those second steps
 * when the logins overlap (G-652).
 *
 * So the strike of a first step is provisional: it is held on a record of the
 * (host, account) it was for, not on the host, and counts nowhere.  If the
 * second step completes the login from the same host within
 * AUTH_2FA_PENDING_SECS, it is dropped.  If not, it then lands on the host
 * like any other strike, the same as if the first step had been refused.
 *
 * It does not let a host spend the KDF budget for free:
 *
 *  - only one first step per (host, account) is provisional while it waits:
 *    repeating it lands that one on the host and strikes for the repeat.  A
 *    completed login then gives back one of those strikes, which nothing can
 *    have decayed within the window (a strike decays AUTH_2FA_PENDING_SECS
 *    after its host's latest at the earliest): N first steps and a completed
 *    login cost N - 1, as before.
 *
 *  - one host holds at most AUTH_2FA_PROVISIONAL_PER_HOST provisional strikes;
 *    the first steps of more accounts strike it at once, given back as above.
 *
 *  - the records are bounded, and one dropped to make room lands its strike.
 *
 * The host's other strikes are never touched (G-137), and the KDF budget token
 * the first step took is not given back.
 */
#define AUTH_2FA_PENDING_SECS		120
/* first steps waiting on their second we remember */
#define AUTH_SERVER_MAX_2FA_PENDING	1024
#define AUTH_2FA_PROVISIONAL_PER_HOST	3

static auth_server_2fa_pending_t *
auth_2fa_pending_find(struct per_vhost_data__auth_server *vhd,
		      const char *host, const char *user)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->pending_2fa)) {
		auth_server_2fa_pending_t *p = lws_container_of(d,
					auth_server_2fa_pending_t, list);

		if (!strcmp(p->host, host) && !strcmp(p->user, user))
			return p;
	} lws_end_foreach_dll(d);

	return NULL;
}

/* forget p, landing its strike on its host if it still holds it */
static void
auth_2fa_pending_drop(struct per_vhost_data__auth_server *vhd,
		      auth_server_2fa_pending_t *p, int land)
{
	lws_dll2_remove(&p->list);
	if (land && p->provisional)
		auth_host_strike(vhd, NULL, p->host, p->host);
	free(p);
}

/*
 * First steps whose second did not come in time strike their host now.  The
 * records are kept oldest first.
 */
static void
auth_2fa_pending_expire(struct per_vhost_data__auth_server *vhd)
{
	uint64_t now = (uint64_t)time(NULL);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			lws_dll2_get_head(&vhd->pending_2fa)) {
		auth_server_2fa_pending_t *p = lws_container_of(d,
				auth_server_2fa_pending_t, list);

		if (now >= p->since && now - p->since < AUTH_2FA_PENDING_SECS)
			break;
		auth_2fa_pending_drop(vhd, p, 1);
	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * The first step of a two-step login from ip for user has just spent a KDF
 * token.  Returns 1 if its strike is held provisionally, or 0 if the caller
 * must strike the host for it as usual.
 */
static int
auth_2fa_pending_add(struct per_vhost_data__auth_server *vhd, struct lws *wsi,
		     const char *ip, const char *user)
{
	char host[AUTH_HOST_KEY_LEN], ukey[64];
	auth_server_2fa_pending_t *p;
	int held = 0;

	/* our own addresses are never struck: nothing to hold or give back */
	if (auth_peer_is_own(ip))
		return 0;

	auth_2fa_pending_expire(vhd);

	auth_host_key(ip, host, sizeof(host));
	auth_account_key(user, ukey, sizeof(ukey));

	p = auth_2fa_pending_find(vhd, host, ukey);
	if (p) {
		/* a repeat: the one held lands, and this one strikes too */
		if (p->provisional) {
			p->provisional = 0;
			auth_host_strike(vhd, wsi, ip, host);
		}
		lws_dll2_remove(&p->list);
		goto stamp;
	}

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->pending_2fa)) {
		auth_server_2fa_pending_t *o = lws_container_of(d,
					auth_server_2fa_pending_t, list);

		if (o->provisional && !strcmp(o->host, host))
			held++;
	} lws_end_foreach_dll(d);

	if (lws_dll2_count(&vhd->pending_2fa) >= AUTH_SERVER_MAX_2FA_PENDING)
		auth_2fa_pending_drop(vhd, lws_container_of(
				lws_dll2_get_head(&vhd->pending_2fa),
				auth_server_2fa_pending_t, list), 1);

	p = malloc(sizeof(*p));
	if (!p)
		return 0;
	memset(p, 0, sizeof(*p));
	lws_strncpy(p->host, host, sizeof(p->host));
	lws_strncpy(p->user, ukey, sizeof(p->user));
	p->provisional = held < AUTH_2FA_PROVISIONAL_PER_HOST;

stamp:
	p->since = (uint64_t)time(NULL);
	lws_dll2_add_tail(&p->list, &vhd->pending_2fa);

	return p->provisional;
}

/*
 * user completed a login with its second factor from ip: settle the strike its
 * waiting first step from the same host cost, by dropping it if it is still
 * held, or giving back one the host was struck for it
 */
static void
auth_2fa_pending_settle(struct per_vhost_data__auth_server *vhd,
			const char *ip, const char *user)
{
	char host[AUTH_HOST_KEY_LEN], ukey[64];
	auth_server_2fa_pending_t *p;
	auth_server_strike_t *s;
	int provisional;

	/* what is left after this is within its window */
	auth_2fa_pending_expire(vhd);

	auth_host_key(ip, host, sizeof(host));
	auth_account_key(user, ukey, sizeof(ukey));

	p = auth_2fa_pending_find(vhd, host, ukey);
	if (!p)
		return;

	provisional = p->provisional;
	auth_2fa_pending_drop(vhd, p, 0);
	if (provisional) {
		lwsl_notice("%s: %s completed its two-step login\n", __func__,
			    host);
		return;
	}

	s = auth_strike_find(&vhd->ip_strikes, host);
	if (!s)
		return;

	auth_strike_decay(s, (uint64_t)time(NULL));
	if (s->strikes > 0)
		s->strikes--;
	if (!s->strikes) {
		lws_dll2_remove(&s->list);
		free(s);
	}

	lwsl_notice("%s: %s gave back its first step's strike\n", __func__,
		    host);
}

/*
 * May an unauthenticated request make us run PBKDF2 now?  100000 rounds of
 * HMAC-SHA512 run inline on the event loop thread, so this bounds how much of
 * the loop requests can spend in it, however they are spread across hosts
 * and names that the per-host and per-account brakes key on.  Returns 0 and
 * takes a token if so.
 */
static int
auth_kdf_budget_take(struct per_vhost_data__auth_server *vhd)
{
	lws_usec_t now = lws_now_usecs();
	uint64_t cap = (uint64_t)vhd->kdf_per_sec * 2000, t = vhd->kdf_tokens;

	/* refill at kdf_per_sec runs a second, up to two seconds' worth */
	if (now > vhd->kdf_last) {
		t += ((uint64_t)(now - vhd->kdf_last) * vhd->kdf_per_sec) /
							LWS_US_PER_MS;
		if (t > cap)
			t = cap;
	}
	vhd->kdf_last = now;

	if (t < 1000) {
		vhd->kdf_tokens = (unsigned int)t;

		return 1;
	}

	vhd->kdf_tokens = (unsigned int)(t - 1000);

	return 0;
}

/*
 * The request Host is replayed into the "iss" parameter of the redirect the
 * OAuth client is sent to, which the client compares byte-for-byte against its
 * configured remote-auth-url (RFC 9207 code mix-up defence).  It arrives from
 * the peer, so constrain it to what a reg-name (with optional port) may
 * actually contain and fall back to the configured auth-domain otherwise --
 * percent-encoding it instead would break that byte-for-byte comparison.
 */
static void
auth_sanitise_host(char *host, size_t host_len, const char *fallback)
{
	size_t n;

	for (n = 0; host[n]; n++)
		if (!((host[n] >= 'a' && host[n] <= 'z') ||
		      (host[n] >= 'A' && host[n] <= 'Z') ||
		      (host[n] >= '0' && host[n] <= '9') ||
		      host[n] == '.' || host[n] == '-' || host[n] == ':')) {
			host[0] = '\0';
			break;
		}

	if (!host[0])
		lws_strncpy(host, fallback, host_len);
}

/*
 * Is the session described by these token claims still live?  0 if so, or 1
 * if it expired or was revoked.  The checks auth_session_jwt() applies to a
 * presented token, split out so the admin ws can repeat them for as long as
 * it is open, from the claims it kept at the upgrade.
 */

static int
auth_session_claims_live(struct lws *wsi,
			 struct per_vhost_data__auth_server *vhd,
			 uint32_t uid, uint32_t sec, uint64_t exp,
			 const char *did)
{
	sqlite3_stmt *stmt;
	int ok = 0;

	if (exp <= (uint64_t)time(NULL)) {
		lwsl_wsi_info(wsi, "%s: session JWT expired", __func__);
		return 1;
	}

	if (!uid)
		return 1;

	if (sqlite3_prepare_v2(vhd->db, "SELECT session_epoch FROM users "
			       "WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW &&
		    (uint32_t)sqlite3_column_int(stmt, 0) == sec)
			ok = 1;
		sqlite3_finalize(stmt);
	}

	if (!ok) {
		lwsl_wsi_notice(wsi, "%s: uid %u session epoch stale, or user "
				"gone: token revoked", __func__, uid);
		return 1;
	}

	if (!did || !did[0])
		return 0;

	ok = 0;
	if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM devices WHERE "
			       "device_id = ? AND uid = ?", -1, &stmt,
			       NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, did, -1, SQLITE_TRANSIENT);
		sqlite3_bind_int(stmt, 2, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW)
			ok = 1;
		sqlite3_finalize(stmt);
	}

	if (!ok) {
		lwsl_wsi_notice(wsi, "%s: device token for a device row that "
				"no longer exists: revoked", __func__);
		return 1;
	}

	return 0;
}

/*
 * Resolve the session JWT presented on wsi, or NULL if there is no *usable*
 * one.  Every lws_jwt_auth_create() in this plugin must come through here.
 *
 * Three things the library deliberately leaves to the caller:
 *
 *  - lws_jwt_auth_create() documents that when no presented occurrence of the
 *    cookie is live, it returns the first that merely *verified*, "so the
 *    caller decides what an expired token means (check lws_jwt_auth_get_exp())".
 *    On the issuer itself an expired token means nothing: every use of it here
 *    asks "is this request a live session".  Accepting one made jwt-validity
 *    unenforceable -- worse, /api/sso_exchange minted a *fresh* JWT from it, so
 *    a captured cookie renewed itself for ever, admin included.
 *
 *  - "sec" (the session epoch) is minted into every token by
 *    lws_auth_issue_jwt() precisely so that bumping users.session_epoch (which
 *    a password reset does) evicts live sessions.  Nothing compared it, so the
 *    documented revocation was inert on the IdP.  Mirrors
 *    protocol_lws_login.c's check.
 *
 *  - a device token carries "did" naming the devices row inserted by
 *    /api/device_token "for granular revocation".  Nothing read that table, so
 *    nothing could revoke a device token before its (ten-year) exp.  Require
 *    the row to still exist.
 *
 * And it must be one of our session or device tokens, signed with the "sso"
 * purpose, not some other kind of token signed with the same jwk (G-188).
 */
static struct lws_jwt_auth *
auth_session_jwt(struct lws *wsi, struct per_vhost_data__auth_server *vhd)
{
	struct lws_jwt_auth_info ai;
	struct lws_jwt_auth *ja;

	if (!vhd->cookie_name[0])
		return NULL;

	memset(&ai, 0, sizeof(ai));
	ai.jwk		= &vhd->jwk;
	ai.cookie_name	= vhd->cookie_name;
	ai.purpose	= LWS_JWT_AUTH_PURPOSE_SSO;

	ja = lws_jwt_auth_create_via_info(wsi, &ai, NULL);
	if (!ja)
		return NULL;

	if (auth_session_claims_live(wsi, vhd, lws_jwt_auth_get_uid(ja),
				     lws_jwt_auth_get_sec(ja),
				     lws_jwt_auth_get_exp(ja),
				     lws_jwt_auth_get_did(ja))) {
		lws_jwt_auth_destroy(&ja);

		return NULL;
	}

	return ja;
}

/* does uid hold the '*' grant in the grants table now? */

static int
auth_uid_is_admin(struct per_vhost_data__auth_server *vhd, uint32_t uid)
{
	sqlite3_stmt *stmt;
	int r = 0;

	if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM grants g JOIN services "
			       "s ON g.service_id = s.service_id WHERE "
			       "g.uid = ? AND s.name = '*' AND "
			       "g.grant_level >= 1", -1, &stmt,
			       NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_int(stmt, 1, (int)uid);
	r = sqlite3_step(stmt) == SQLITE_ROW;
	sqlite3_finalize(stmt);

	return r;
}

/*
 * The admin ws is authorised by the session cookie at the upgrade, but lives
 * on after it: a password reset, the account's deletion or demotion, or the
 * token simply expiring, must end it too.  So every admin op, every write and
 * a periodic timer come back here with the claims kept at the upgrade.
 * Returns 0 if the socket may carry on, else sets the close reason and returns
 * 1, the caller then returns -1 to close it.
 */

static int
auth_admin_ws_revoked(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		      struct per_session_data__auth_server *pss)
{
	static const char reason[] = "admin session ended";

	if (!auth_session_claims_live(wsi, vhd, pss->ws_uid, pss->ws_sec,
				      pss->ws_exp, pss->ws_did) &&
	    auth_uid_is_admin(vhd, pss->ws_uid))
		return 0;

	lwsl_wsi_notice(wsi, "%s: closing admin ws of uid %u", __func__,
			pss->ws_uid);
	lws_close_reason(wsi, LWS_CLOSE_STATUS_POLICY_VIOLATION,
			 (uint8_t *)reason, sizeof(reason) - 1);

	return 1;
}

/*
 * A session was just revoked or an account's grants changed: have every admin
 * ws on the vhost re-check itself now (in SERVER_WRITEABLE), rather than at
 * its next op or timer
 */

static void
auth_admin_ws_recheck_all(struct per_vhost_data__auth_server *vhd)
{
	lws_callback_on_writable_all_protocol_vhost(vhd->vhost, vhd->protocol);
}

/*
 * Cross-site WebSocket hijacking: a ws upgrade is not subject to the
 * same-origin policy and carries the ambient session cookie, and SameSite=Lax
 * does not stop a page on a *same-site* host (a sibling subdomain, or the
 * apps on the parent domain) from sending it.  The only legitimate client of
 * the admin ws is the console page this vhost serves, so the Origin must be
 * this vhost's own: https://<the Host / :authority the request was sent to>.
 * A browser always sends Origin on a ws upgrade, and "null" never matches.
 * 0 if it is ours, 1 to refuse.
 */

static int
auth_admin_ws_origin_ok(struct lws *wsi)
{
	return lws_http_origin_check(wsi, NULL, LWS_HOC_REQUIRE_ORIGIN);
}

/*
 * The browser resolves the redirect_uri it is sent to by the WHATWG URL
 * rules: in the path, "%2e" in any case is a '.', a '\' is a '/' for http(s),
 * and tab / CR / LF are dropped.  Read the path the way it will, and refuse
 * one with a ".." segment, which would leave the registered path prefix;
 * anything that would need its bytes dropped is refused outright.  An
 * escaped '/' ("%2f") is taken as a '/' as well, since the page it reaches
 * may decode it.
 */
static int
auth_redirect_uri_unsafe(const char *uri)
{
	const char *p = strstr(uri, "://");
	int dots = 0, seg = 1; /* dots so far in a segment that is all dots */

	/*
	 * The authority is compared with the registration as it is.  A "://"
	 * after the first '/', '?' or '#' is not the scheme's, and then there
	 * is no authority: all of it is read as a path
	 */
	if (p && lws_ptr_diff_size_t(p, uri) == strcspn(uri, "/?#")) {
		p += 3;
		while (*p && *p != '/' && *p != '\\' && *p != '?' && *p != '#') {
			if ((unsigned char)*p <= ' ' || *p == 0x7f)
				return 1;
			p++;
		}
	} else
		p = uri;

	while (1) {
		char c = *p;

		if (c && ((unsigned char)c <= ' ' || c == 0x7f))
			return 1;

		if (c == '%' && p[1] == '2' && (p[2] == 'e' || p[2] == 'E')) {
			c = '.';
			p += 2;
		} else if (c == '%' && p[1] == '2' && (p[2] == 'f' || p[2] == 'F')) {
			c = '/';
			p += 2;
		} else if (c == '\\')
			c = '/';

		if (!c || c == '/' || c == '?' || c == '#') {
			/* the segment that just ended */
			if (seg && dots == 2)
				return 1;
			if (!c || c == '?' || c == '#')
				return 0;

			dots = 0;
			seg = 1;
		} else if (c == '.')
			dots++;
		else
			seg = 0;

		p++;
	}
}

/*
 * An admin's edit of an account's grants, "service:level, service:level",
 * with ',' or ';' between them and whitespace allowed anywhere around the
 * parts.  It used to be split by hand, keeping whatever surrounded the
 * service name as part of it: "a:1, warmcat-deaddrop:2" granted a service
 * called " warmcat-deaddrop", which nothing asks for, so the account was
 * listed as holding the grant and refused it everywhere.
 *
 * A service name is what lws-login and the apps ask for: 1 - 63 of
 * [A-Za-z0-9._-], or "*".  The level is a decimal 0 - 9999; 0 means no
 * grant, and the entry is dropped.  Anything else refuses the whole edit,
 * so a typo can't apply half of it.
 *
 * Returns the number of grants in g[], or -1 if it doesn't parse.
 */

#define AUTH_EDIT_MAX_GRANTS 32

typedef struct auth_grant_edit {
	char			name[64];
	int			level;
} auth_grant_edit_t;

static int
auth_service_name_ok(const char *n, size_t len)
{
	size_t i;

	if (len == 1 && n[0] == '*')
		return 1;

	if (!len || len > 63)
		return 0;

	for (i = 0; i < len; i++)
		if (!((n[i] >= 'a' && n[i] <= 'z') ||
		      (n[i] >= 'A' && n[i] <= 'Z') ||
		      (n[i] >= '0' && n[i] <= '9') ||
		      n[i] == '.' || n[i] == '_' || n[i] == '-'))
			return 0;

	return 1;
}

static int
auth_parse_grants_edit(const char *in, auth_grant_edit_t *g, int max)
{
	enum { WANT_NAME, WANT_LEVEL, WANT_SEP } st = WANT_NAME;
	lws_tokenize_t ts;
	int n = 0, lvl;
	size_t i;

	lws_tokenize_init(&ts, in, LWS_TOKENIZE_F_AGG_COLON |
				   LWS_TOKENIZE_F_MINUS_NONTERM |
				   LWS_TOKENIZE_F_DOT_NONTERM |
				   LWS_TOKENIZE_F_ASTERISK_NONTERM |
				   LWS_TOKENIZE_F_NO_FLOATS |
				   LWS_TOKENIZE_F_NO_INTEGERS);
	ts.len = strlen(in);

	do {
		ts.e = (int8_t)lws_tokenize(&ts);

		switch (ts.e) {
		case LWS_TOKZE_TOKEN_NAME_COLON:
			if (st != WANT_NAME || n == max ||
			    !auth_service_name_ok(ts.token, ts.token_len))
				return -1;
			lws_strnncpy(g[n].name, ts.token, ts.token_len,
				     sizeof(g[n].name));
			st = WANT_LEVEL;
			break;

		case LWS_TOKZE_TOKEN:
			if (st != WANT_LEVEL || !ts.token_len ||
			    ts.token_len > 4)
				return -1;
			lvl = 0;
			for (i = 0; i < ts.token_len; i++) {
				if (ts.token[i] < '0' || ts.token[i] > '9')
					return -1;
				lvl = (lvl * 10) + (ts.token[i] - '0');
			}
			g[n].level = lvl;
			if (lvl)
				n++;
			st = WANT_SEP;
			break;

		case LWS_TOKZE_DELIMITER:
			if (st != WANT_SEP ||
			    (ts.token[0] != ',' && ts.token[0] != ';'))
				return -1;
			st = WANT_NAME;
			break;

		case LWS_TOKZE_ENDED:
			/* nothing, or ends after a level, or a trailing sep */
			if (st == WANT_LEVEL)
				return -1;
			break;

		default:
			return -1;
		}
	} while (ts.e > 0);

	return n;
}

/*
 * Is redirect_uri under one of the comma-separated registered uris?  The
 * scheme and authority compare case-insensitively, the path exactly, and
 * the registered part must end at a path, query or fragment boundary of
 * redirect_uri.
 */
static int
auth_redirect_uri_listed(const char *redirect_uri, const char *uris)
{
	const char *p = uris;

	while (p && *p) {
		const char *comma, *ps;
		size_t len, alen;
		char next;

		while (*p == ' ' || *p == '\r' || *p == '\n')
			p++;
		comma = strchr(p, ',');
		len = comma ? lws_ptr_diff_size_t(comma, p) : strlen(p);
		while (len && (p[len - 1] == ' ' || p[len - 1] == '\r' ||
			       p[len - 1] == '\n'))
			len--;
		while (len && p[len - 1] == '/')
			len--;

		if (len) {
			/* where the registration's path starts, if it has one */
			ps = strstr(p, "://");
			ps = ps && ps < p + len ? ps + 3 : p;
			while (ps < p + len && *ps != '/' && *ps != '?' &&
			       *ps != '#')
				ps++;
			alen = lws_ptr_diff_size_t(ps, p);

			if (!strncasecmp(redirect_uri, p, alen) &&
			    !strncmp(redirect_uri + alen, ps, len - alen)) {
				next = redirect_uri[len];
				if (next == '\0' || next == '/' || next == '?' ||
				    next == '#')
					return 1;
			}
		}

		p = comma ? comma + 1 : NULL;
	}

	return 0;
}

static int
auth_verify_redirect_uri(struct per_vhost_data__auth_server *vhd,
			 const char *client_id, const char *redirect_uri)
{
	const char *uris;
	sqlite3_stmt *stmt;
	int valid = 0;

	if (!redirect_uri || !redirect_uri[0] ||
	    auth_redirect_uri_unsafe(redirect_uri))
		return 0;

	if (client_id && client_id[0]) {
		if (sqlite3_prepare_v2(vhd->db, "SELECT redirect_uris FROM oauth_clients WHERE client_id = ?", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_text(stmt, 1, client_id, -1, SQLITE_STATIC);
			if (sqlite3_step(stmt) == SQLITE_ROW) {
				uris = (const char *)sqlite3_column_text(stmt, 0);
				if (uris)
					valid = auth_redirect_uri_listed(
							redirect_uri, uris);
			} else {
				lwsl_info("%s: no oauth_clients row for client_id='%s'\n",
					  __func__, client_id);
			}
			sqlite3_finalize(stmt);
		}
	} else {
		if (sqlite3_prepare_v2(vhd->db, "SELECT redirect_uris FROM oauth_clients", -1, &stmt, NULL) == SQLITE_OK) {
			while (!valid && sqlite3_step(stmt) == SQLITE_ROW) {
				uris = (const char *)sqlite3_column_text(stmt, 0);
				if (uris)
					valid = auth_redirect_uri_listed(
							redirect_uri, uris);
			}
			sqlite3_finalize(stmt);
		}
	}
	return valid;
}

static int
send_auth_headers(struct lws *wsi, struct per_session_data__auth_server *pss, const char *content_type, const char *cookie1, const char *cookie2)
{
	uint8_t buf[AUTH_SERVER_RESP_HDR_SZ + LWS_PRE], *start = &buf[LWS_PRE],
		*p = start, *end = &buf[sizeof(buf) - 1], *pq;
	unsigned int resp_code = pss->http_response_code ? pss->http_response_code : HTTP_STATUS_OK;
        size_t amount = (size_t)lws_buflist_next_segment_len(&pss->tx_buflist, &pq);

	/*
	 * These answers are no-store and may set the session cookies; the
	 * pages carry the csrf double-submit token next to values from the
	 * request.  None of them is compressed, so the compressed length can't
	 * leak the token (BREACH)
	 */
	if (lws_http_compression_opt_out(wsi))
		return -1;

        if (lws_add_http_common_headers(wsi, resp_code, content_type,
                                        (unsigned int)(amount ? amount - LWS_PRE: LWS_ILLEGAL_HTTP_CONTENT_LEN), &p,
                                        end)) {
                lwsl_wsi_err(wsi, "common headers for %u did not fit a %d "
				  "byte header block", resp_code,
			     (int)AUTH_SERVER_RESP_HDR_SZ);

                return -1;
        }

	if (pss->totp_required &&
	    auth_add_hdr(wsi, "X-Requires-TOTP:", "1", &p, end))
		return -1;

	if (auth_add_hdr(wsi, "Cache-Control:",
			 "no-cache, no-store, must-revalidate", &p, end) ||
	    auth_add_hdr(wsi, "Pragma:", "no-cache", &p, end) ||
	    auth_add_hdr(wsi, "Expires:", "0", &p, end))
		return -1;

	/*
	 * These two are the large ones: the session JWT and
	 * auth_refresh_session.  They are only present on the responses that
	 * establish a session, ie exactly the ones the user cares about, so a
	 * failure here must be loud.
	 */

	if (cookie1 && auth_add_hdr(wsi, "set-cookie:", cookie1, &p, end))
		return -1;

	if (cookie2 && auth_add_hdr(wsi, "set-cookie:", cookie2, &p, end))
		return -1;

	if (lws_finalize_write_http_header(wsi, start, &p, end)) {
		lwsl_wsi_err(wsi, "unable to write the response header block "
				  "(%d bytes used of %d)",
			     (int)lws_ptr_diff(p, start),
			     (int)AUTH_SERVER_RESP_HDR_SZ);

		return -1;
	}

        if (pss->tx_buflist)
                lws_callback_on_writable(wsi);
        else
                return lws_http_transaction_completed(wsi);

        return 0;
}

static int
auth_check_csrf(struct lws *wsi, struct per_vhost_data__auth_server *vhd, struct per_session_data__auth_server *pss)
{
	const char *csrf_form = lws_spa_get_string(pss->spa, EP_CSRF);
	char csrf_ck[64] = {0};
	size_t csrf_len = sizeof(csrf_ck);

	lwsl_wsi_debug(wsi, "sso_exchange: Cookie header is %d bytes",
				lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_COOKIE));

	lws_http_cookie_get(wsi, AUTH_SERVER_CSRF_COOKIE, csrf_ck, &csrf_len);

	if (!csrf_form || !csrf_ck[0] || strlen(csrf_ck) != strlen(csrf_form) || lws_timingsafe_bcmp(csrf_ck, csrf_form, (uint32_t)strlen(csrf_ck))) {
		/*
		 * State the mismatch precisely (which half is missing, and the
		 * lengths) but never log the values themselves: they are
		 * session credentials.  Logging the whole raw Cookie header
		 * here used to copy live refresh tokens into the logs.
		 */
		lwsl_wsi_notice(wsi, "csrf double-submit failed: form %s, "
				"cookie %s (lens %d vs %d)",
				csrf_form ? "present" : "MISSING",
				csrf_ck[0] ? "present" : "MISSING",
				csrf_form ? (int)strlen(csrf_form) : 0,
				(int)strlen(csrf_ck));
		auth_record_strike(vhd, wsi, pss->client_addr);
		return -1;
	}
	return 0;
}

/*
 * Return the caller's csrf token in csrf (which must be at least 33 bytes),
 * minting a fresh one when the caller presented none.
 *
 * A presented value is only adopted if it has the exact 32-lowercase-hex
 * shape we are the only setter of: the token is composed into a JSON
 * string (/api/status) and into an HTML attribute (/api/device), and even
 * with the __Host- prefix keeping siblings out, a value we did not mint
 * must not be able to break out of either context.  Anything else is
 * treated as "no token": the caller is given a fresh one, which also
 * overwrites the bogus cookie.
 *
 * Returns 1 if the caller already holds this token (no Set-Cookie
 * needed), 0 if it was just minted and must be handed out.
 */
static int
auth_csrf_get_or_make(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		      char *csrf, size_t csrf_size)
{
	size_t csrf_len = csrf_size;
	uint8_t rnd[16];
	int n;

	csrf[0] = '\0';

	if (!lws_http_cookie_get(wsi, AUTH_SERVER_CSRF_COOKIE, csrf,
				 &csrf_len) &&
	    strlen(csrf) == 32) {
		for (n = 0; n < 32; n++)
			if (!((csrf[n] >= '0' && csrf[n] <= '9') ||
			      (csrf[n] >= 'a' && csrf[n] <= 'f')))
				break;

		if (n == 32)
			return 1;

		lwsl_wsi_notice(wsi, "discarding malformed csrf cookie");
	}

	lws_get_random(vhd->context, rnd, sizeof(rnd));
	lws_hex_from_byte_array(rnd, sizeof(rnd), csrf, csrf_size);

	return 0;
}

/*
 * Compose the Set-Cookie handing out a csrf token from
 * auth_csrf_get_or_make() into out.
 *
 * F-048: deliberately not composed with lws_http_cookie_compose(): this is a
 * browser-session cookie (no Max-Age), which that api's fixed scoping does
 * not express.  Every input is fixed-shape (the __Host- name, a 32-hex
 * value, Path=/, no Domain, Secure, all that prefix requires), so the result
 * is provably 89 bytes and cannot truncate in AUTH_SERVER_CSRF_SC_SZ.
 */
#define AUTH_SERVER_CSRF_SC_SZ 128

static void
auth_csrf_set_cookie(char out[AUTH_SERVER_CSRF_SC_SZ], const char *csrf)
{
	lws_snprintf(out, AUTH_SERVER_CSRF_SC_SZ, AUTH_SERVER_CSRF_COOKIE
		     "=%s; Path=/; SameSite=Lax; HttpOnly; Secure", csrf);
}

/*
 * Delete the auth_sessions row for EVERY auth_refresh_session value the
 * browser presented: jars can legitimately hold several same-named values
 * (host-only alongside Domain-scoped), and deleting only the
 * first-or-nothing left live rows behind -- which then keep "silent
 * renewal" half-alive on other hosts after this logout.
 *
 * It logs how many values were presented and how many rows went, for the
 * logout paths that call it.
 */
static void
auth_server_destroy_refresh_sessions(struct lws *wsi,
				     struct per_vhost_data__auth_server *vhd)
{
	char refresh_tk[128];
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	int deleted = 0, saw = 0;
#endif
	int n;

	for (n = 0; n < 16; n++) {
		size_t rl = sizeof(refresh_tk);
		sqlite3_stmt *stmt;
		int m;

		m = lws_http_cookie_get_nth(wsi, "auth_refresh_session", n,
					    refresh_tk, &rl);
		if (m) {
			/*
			 * 2 is "too large for the buffer": skip it and look
			 * behind it, or one planted oversized value would
			 * hide every real one and logout would delete no
			 * rows at all.
			 */
			if (m != 2)
				break;
			continue;
		}
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
		saw++;
#endif
		if (!refresh_tk[0])
			continue;
		if (sqlite3_prepare_v2(vhd->db,
				       "DELETE FROM auth_sessions "
				       "WHERE session_id = ?",
				       -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_text(stmt, 1, refresh_tk, -1,
					  SQLITE_TRANSIENT);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
			deleted++;
#endif
		} else
			lwsl_wsi_err(wsi, "DB prepare failed: %s",
				     sqlite3_errmsg(vhd->db));
	}

	lwsl_wsi_notice(wsi, "logout: %d auth_refresh_session value(s) "
			"presented, %d session row(s) deleted", saw, deleted);
}

/*
 * Compose the clearing Set-Cookie headers a session teardown emits: the
 * session JWT, the legacy auth_csrf and auth_refresh_session, each in its
 * Domain-scoped and its host-only form (a jar can hold both), and the
 * host-only AUTH_SERVER_CSRF_COOKIE.  Entries
 * that would not fit come back empty and must be skipped by the caller,
 * see auth_server_clear_cookie().
 */
static void
auth_server_clear_session_cookies(struct per_vhost_data__auth_server *vhd,
				  char hdr[AUTH_SERVER_CLEAR_COOKIES]
					  [AUTH_SERVER_CLEAR_COOKIE_SZ])
{
	char exp[64];
	time_t t = 0;
#if defined(WIN32) || defined(_WIN32)
	struct tm tmp;
	struct tm *tm = gmtime_s(&tmp, &t) == 0 ? &tmp : NULL;
#else
	struct tm tmp;
	struct tm *tm = gmtime_r(&t, &tmp);
#endif

	if (tm)
		strftime(exp, sizeof(exp), "%a, %d %b %Y %H:%M:%S GMT", tm);
	else
		exp[0] = '\0';

	auth_server_clear_cookie(hdr[0], vhd->cookie_name,
				 vhd->cookie_domain, exp);
	auth_server_clear_cookie(hdr[1], vhd->cookie_name, NULL, exp);
	auth_server_clear_cookie(hdr[2], "auth_csrf",
				 vhd->cookie_domain, exp);
	auth_server_clear_cookie(hdr[3], "auth_csrf", NULL, exp);
	auth_server_clear_cookie(hdr[4], "auth_refresh_session",
				 vhd->cookie_domain, exp);
	auth_server_clear_cookie(hdr[5], "auth_refresh_session", NULL, exp);
	auth_server_clear_cookie(hdr[6], AUTH_SERVER_CSRF_COOKIE, NULL, exp);
}

/*
 * Emit the composed clearing Set-Cookies, skipping any that did not fit.
 * Returns nonzero if a header did not fit in the caller's header buffer.
 */
static int
auth_server_add_clear_cookies(struct lws *wsi,
			      char hdr[AUTH_SERVER_CLEAR_COOKIES]
				      [AUTH_SERVER_CLEAR_COOKIE_SZ],
			      unsigned char **p, unsigned char *end)
{
	int n;

	for (n = 0; n < AUTH_SERVER_CLEAR_COOKIES; n++)
		if (hdr[n][0] &&
		    lws_add_http_header_by_name(wsi,
				(unsigned char *)"set-cookie:",
				(unsigned char *)hdr[n],
				(int)strlen(hdr[n]), p, end))
			return 1;

	return 0;
}

/*
 * Resolve the uid behind the auth_refresh_session cookie(s) presented on wsi.
 *
 * A browser can legitimately hold several cookies sharing this one name at
 * once -- a host-only cookie from one login flow alongside a Domain-scoped one
 * from another -- and RFC 6265 orders same-path cookies oldest-first.  The
 * live session is therefore not necessarily the first value in the header:
 * walk every presented value against auth_sessions and use the first that
 * resolves to an unexpired row.
 *
 * Every value is walked even after one resolves or when none do, and a
 * one-line account of what was seen (counts and states only, never the secret
 * values) is composed into note[] so denial logs can say exactly why renewal
 * failed -- "2 values: 1 expired, 1 not in db" instead of a bare 401.
 *
 * A row whose session is past max-session-secs counts as expired whatever its
 * own expires says.  Rows from before auth_time was stored have 0 there: the
 * session they belong to logged in at least as long ago as the row was
 * minted, which was refresh-validity-secs before it expires, so that is taken
 * as its auth_time.
 *
 * Returns the resolved uid, with the session's auth_time in *auth_time, or 0
 * if no presented value resolves.
 */
static uint32_t
auth_resolve_refresh_session(struct lws *wsi,
			     struct per_vhost_data__auth_server *vhd,
			     uint64_t *auth_time, char *note, size_t note_len)
{
	int n, expired = 0, unknown = 0, seen = 0, oversized = 0, ended = 0;
	char refresh_tk[128];
	uint64_t now = (uint64_t)time(NULL);
	uint32_t uid = 0;

	for (n = 0; n < 16; n++) {
		size_t rl = sizeof(refresh_tk);
		sqlite3_stmt *stmt;
		int m;

		m = lws_http_cookie_get_nth(wsi, "auth_refresh_session", n,
					    refresh_tk, &rl);
		if (m) {
			if (m != 2)
				break; /* no more occurrences */
			/*
			 * 2 means "too large for the buffer", not "no more":
			 * treating them the same let anyone able to set a
			 * cookie in this scope (a sibling subdomain under
			 * cookie-domain, ie cookie tossing) plant one
			 * oversized same-named value that hid every real one
			 * behind it.  Skip it and keep walking, exactly as
			 * lws_jwt_auth_create() does.
			 */
			oversized++;
			continue;
		}

		seen++;

		if (!refresh_tk[0]) {
			unknown++;
			continue;
		}

		if (sqlite3_prepare_v2(vhd->db,
				       "SELECT uid, expires, auth_time FROM "
				       "auth_sessions WHERE session_id = ?",
				       -1, &stmt, NULL) != SQLITE_OK) {
			unknown++;
			continue;
		}

		sqlite3_bind_text(stmt, 1, refresh_tk, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			uint64_t exp = (uint64_t)sqlite3_column_int64(stmt, 1),
				 at = (uint64_t)sqlite3_column_int64(stmt, 2);

			if (!at)
				at = exp > vhd->refresh_token_validity_secs ?
					exp - vhd->refresh_token_validity_secs :
					0;

			if (now >= exp)
				expired++;
			else if (now >= auth_session_end(vhd, at))
				ended++;
			else {
				uid = (uint32_t)sqlite3_column_int(stmt, 0);
				*auth_time = at;
				sqlite3_finalize(stmt);
				break;
			}
		} else
			unknown++;
		sqlite3_finalize(stmt);
	}

	lws_snprintf(note, note_len, "%d auth_refresh_session value(s) "
			"presented: %d expired, %d past max-session-secs, "
			"%d not in db, %d live, %d oversized",
			seen, expired, ended, unknown, uid ? 1 : 0, oversized);

	return uid;
}

/*
 * Resolve the session a request presents, as every path that renews one does:
 * the session JWT if it is live, else, with refresh sessions enabled, an
 * auth_refresh_session.  Either way the session must not be past
 * max-session-secs since its login; its auth_time comes back in *auth_time for
 * whatever is minted for it to carry on.
 *
 * A session JWT from before auth_time was minted into them is at most
 * jwt-validity-secs old, and its session logged in no later than it was
 * issued, so its iat is taken as its auth_time.
 *
 * *was_refreshed is set if it was the refresh session that resolved, so the
 * caller knows the browser holds no usable session JWT and wants one set.
 * note[] says why nothing resolved, for the denial log.
 *
 * Returns the uid, or 0 if the request presents no session that may renew.
 */
static uint32_t
auth_session_resolve(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		     uint64_t *auth_time, int *was_refreshed, char *note,
		     size_t note_len)
{
	struct lws_jwt_auth *ja = auth_session_jwt(wsi, vhd);
	int jwt_ended = 0;
	uint32_t uid = 0;
	char rnote[128];

	*was_refreshed = 0;
	*auth_time = 0;

	if (ja) {
		uint64_t at = lws_jwt_auth_get_auth_time(ja);

		if (!at)
			at = lws_jwt_auth_get_iat(ja);

		if ((uint64_t)time(NULL) < auth_session_end(vhd, at)) {
			uid = lws_jwt_auth_get_uid(ja);
			*auth_time = at;
		} else
			jwt_ended = 1;

		lws_jwt_auth_destroy(&ja);

		if (uid)
			return uid;
	}

	if (vhd->refresh_token_validity_secs > 0) {
		uid = auth_resolve_refresh_session(wsi, vhd, auth_time, rnote,
						   sizeof(rnote));
		*was_refreshed = !!uid;
	} else
		lws_strncpy(rnote, "refresh sessions disabled on this server",
			    sizeof(rnote));

	if (!uid)
		lws_snprintf(note, note_len, "auth_session JWT %s; %s",
			     jwt_ended ? "past max-session-secs" :
			     "absent or unusable", rnote);

	return uid;
}

static int
lws_auth_api_sso_exchange(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
			  struct per_session_data__auth_server *pss)
{
	/*
	 * Every path, including the early CSRF refusal that jumps to send:,
	 * hands these to send_auth_headers(), so they must be initialised
	 * before the first goto: a jump past a declaration skips its
	 * initialiser.
	 */
	char cookie_hdr[LWS_SSO_MAX_COOKIE] = {0};
	char refresh_hdr[LWS_SSO_MAX_COOKIE] = {0};
	char pl[1024 + LWS_PRE];
	int len;

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"CSRF validation failed\"}");
		goto send;
	}

	const char *redirect_uri = lws_spa_get_string(pss->spa, EP_REDIRECT_URI);
	if (redirect_uri && redirect_uri[0]) {
		char alt_uri[512];
		lws_strncpy(alt_uri, redirect_uri, sizeof(alt_uri));
		char *sfx = strstr(alt_uri, "/.lws-login-sso");
		if (sfx) *sfx = '\0';

		if (!auth_verify_redirect_uri(vhd, NULL, alt_uri)) {
			pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Untrusted redirect URI\"}");
			lwsl_wsi_notice(wsi, "denied: untrusted redirect_uri "
					"'%s'", redirect_uri);
			goto send;
		}
	}

	char rnote[256];
	uint64_t auth_time;
	int was_refreshed;
	uint32_t uid = auth_session_resolve(wsi, vhd, &auth_time,
					    &was_refreshed, rnote,
					    sizeof(rnote));

	if (!uid) {
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid session\"}");
		/*
		 * This is THE renewal failure path: say which credential was
		 * missing and what happened to each refresh value, so "why was
		 * it denied" is answerable from the log alone.
		 */
		lwsl_wsi_notice(wsi, "denied: %s", rnote);
		goto send;
	}

	lwsl_wsi_info(wsi, "uid %u resolved via %s", uid,
		      was_refreshed ? "auth_refresh_session" :
				      "auth_session JWT");

	char username[128] = {0};
	sqlite3_stmt *stmt;
	if (sqlite3_prepare_v2(vhd->db, "SELECT username FROM users WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW)
			lws_strncpy(username, (const char *)sqlite3_column_text(stmt, 0), sizeof(username));
		sqlite3_finalize(stmt);
	}

	char jwt[1024];
	size_t jwt_len = sizeof(jwt);
	if (!lws_auth_generate_token(vhd, username, uid, auth_time,
				     pss->client_addr, jwt, &jwt_len)) {
		pss->http_response_code = HTTP_STATUS_OK;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"token\":\"%s\"}", jwt);
		
		if (was_refreshed && vhd->cookie_name[0] &&
		    lws_http_cookie_compose(cookie_hdr, sizeof(cookie_hdr),
					    vhd->cookie_name, jwt,
					    vhd->cookie_domain,
					    auth_session_life(vhd, auth_time,
						vhd->jwt_validity_secs),
					    NULL) < 0) {
			/*
			 * F-048: fail closed rather than emit a Set-Cookie
			 * whose HttpOnly / SameSite / Secure tail was
			 * truncated; the token is still in the JSON body
			 */
			lwsl_wsi_err(wsi, "%s: %s Set-Cookie too large "
				     "for the composed buffer (token %d, "
				     "domain %d)", __func__, vhd->cookie_name,
				     (int)strlen(jwt),
				     (int)strlen(vhd->cookie_domain));
			cookie_hdr[0] = '\0';
		}
		goto send;
	}

	pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"server_error\"}");

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", cookie_hdr[0] ? cookie_hdr : NULL, refresh_hdr[0] ? refresh_hdr : NULL);
}

static void
generate_user_code(struct lws_context *cx, char *out)
{
	uint8_t rnd[8];
	const char *charset = "BCDFGHJKLMNPQRSTVWXZ23456789";
	size_t clen = strlen(charset);
	int i;

	lws_get_random(cx, rnd, sizeof(rnd));
	for (i = 0; i < 4; i++) {
		out[i] = charset[rnd[i] % clen];
	}
	out[4] = '-';
	for (i = 0; i < 4; i++) {
		out[i + 5] = charset[rnd[i + 4] % clen];
	}
	out[9] = '\0';
}

/* device codes waiting to be approved, for everyone, and for one host */
#define AUTH_SERVER_MAX_DEVICE_CODES		1024
#define AUTH_SERVER_MAX_DEVICE_CODES_PER_HOST	4

static int
auth_device_codes_pending(struct per_vhost_data__auth_server *vhd,
			  const char *host)
{
	sqlite3_stmt *stmt;
	int pending = 0;

	if (sqlite3_prepare_v2(vhd->db, host ?
			"SELECT COUNT(*) FROM device_codes WHERE host = ?" :
			"SELECT COUNT(*) FROM device_codes",
			       -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	if (host)
		sqlite3_bind_text(stmt, 1, host, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW)
		pending = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);

	return pending;
}

static int
lws_auth_api_device_auth(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
			 struct per_session_data__auth_server *pss)
{
	char pl[1024 + LWS_PRE], host[AUTH_HOST_KEY_LEN];
	int len;
	char device_code[65];
	char user_code[16];
	uint8_t rnd[32];
	sqlite3_stmt *stmt;
	uint64_t now = (uint64_t)time(NULL);
	uint64_t expires = now + (15 * 60); /* 15 minutes to pair */
	int pending;

	/*
	 * This endpoint is a bare unauthenticated POST -- no session, no CSRF
	 * check -- and the only DELETE FROM device_codes is on a *successful*
	 * /api/device_token redemption, so rows from abandoned or synthetic
	 * pairings used to accumulate for ever, growing the database and the
	 * table every device_token poll scans.  Reap what has expired, then
	 * refuse to mint more than a sane number of simultaneously pending
	 * codes: a real deployment has a handful in flight at a time.
	 *
	 * Each host, an IPv4 address or IPv6 /64 (see auth_host_key()), only
	 * gets a small share of those, or one client asking over and over
	 * would hold all of them for their 15 minutes, and nobody else could
	 * pair a device.
	 */
	if (sqlite3_prepare_v2(vhd->db, "DELETE FROM device_codes WHERE "
			       "expires <= ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int64(stmt, 1, (sqlite_int64)now);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}

	auth_host_key(pss->client_addr, host, sizeof(host));

	pending = auth_device_codes_pending(vhd, host);
	if (pending >= AUTH_SERVER_MAX_DEVICE_CODES_PER_HOST) {
		lwsl_wsi_notice(wsi, "%s: %s already has %d device codes "
				"pending, refusing", __func__, host, pending);
		pss->http_response_code = HTTP_STATUS_SERVICE_UNAVAILABLE;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
				   "{\"error\":\"slow_down\"}");
		goto send;
	}

	pending = auth_device_codes_pending(vhd, NULL);
	if (pending >= AUTH_SERVER_MAX_DEVICE_CODES) {
		lwsl_wsi_warn(wsi, "%s: %d device codes already pending, "
			      "refusing", __func__, pending);
		pss->http_response_code = HTTP_STATUS_SERVICE_UNAVAILABLE;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
				   "{\"error\":\"slow_down\"}");
		goto send;
	}

	lws_get_random(vhd->context, rnd, 32);
	lws_hex_from_byte_array(rnd, 32, device_code, 65);
	generate_user_code(vhd->context, user_code);

	if (sqlite3_prepare_v2(vhd->db, "INSERT INTO device_codes (device_code, user_code, uid, expires, status, host) VALUES (?, ?, 0, ?, 0, ?)", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, device_code, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 2, user_code, -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt, 3, (sqlite_int64)expires);
		sqlite3_bind_text(stmt, 4, host, -1, SQLITE_STATIC);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}

	pss->http_response_code = HTTP_STATUS_OK;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
			"{\"device_code\":\"%s\",\"user_code\":\"%s\",\"verification_uri\":\"https://%s/\",\"expires_in\":900,\"interval\":5}",
			device_code, user_code, vhd->auth_domain);

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

static int
lws_auth_api_device_token(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
			  struct per_session_data__auth_server *pss)
{
	char pl[1024 + LWS_PRE];
	int len;
	const char *device_code = lws_spa_get_string(pss->spa, EP_DEVICE_CODE);
	sqlite3_stmt *stmt;
	uint64_t now = (uint64_t)time(NULL);
	int status = -1;
	uint32_t uid = 0;
	uint64_t expires = 0;

	if (!device_code || !device_code[0]) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_request\"}");
		goto send;
	}

	if (sqlite3_prepare_v2(vhd->db, "SELECT status, uid, expires FROM device_codes WHERE device_code = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, device_code, -1, SQLITE_STATIC);
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			status = sqlite3_column_int(stmt, 0);
			uid = (uint32_t)sqlite3_column_int(stmt, 1);
			expires = (uint64_t)sqlite3_column_int64(stmt, 2);
		}
		sqlite3_finalize(stmt);
	}

	if (status == -1) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"expired_token\"}");
		goto send;
	}

	if (now > expires) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"expired_token\"}");
		goto send;
	}

	if (status == 0) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"authorization_pending\"}");
		goto send;
	}

	if (status == 1 && uid > 0) {
		char username[128] = {0};
		if (sqlite3_prepare_v2(vhd->db, "SELECT username FROM users WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_int(stmt, 1, (int)uid);
			if (sqlite3_step(stmt) == SQLITE_ROW)
				lws_strncpy(username, (const char *)sqlite3_column_text(stmt, 0), sizeof(username));
			sqlite3_finalize(stmt);
		}

		char jwt[1024];
		size_t jwt_len = sizeof(jwt);
		if (!lws_auth_generate_device_token(vhd, username, uid, device_code,
						    pss->client_addr, jwt,
						    &jwt_len)) {
			pss->http_response_code = HTTP_STATUS_OK;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"access_token\":\"%s\",\"token_type\":\"bearer\"}", jwt);

			/* Insert into devices table for granular revocation */
			if (sqlite3_prepare_v2(vhd->db, "INSERT OR IGNORE INTO devices (device_id, uid, name, created) VALUES (?, ?, ?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_text(stmt, 1, device_code, -1, SQLITE_STATIC);
				sqlite3_bind_int(stmt, 2, (int)uid);
				sqlite3_bind_text(stmt, 3, "Headless Device", -1, SQLITE_STATIC);
				sqlite3_bind_int64(stmt, 4, (sqlite_int64)time(NULL));

				sqlite3_step(stmt);
				sqlite3_finalize(stmt);
			} else {
				lwsl_err("%s: Failed to prepare device registration query: %s\n", __func__, sqlite3_errmsg(vhd->db));
			}

			/* Consume code */
			if (sqlite3_prepare_v2(vhd->db, "DELETE FROM device_codes WHERE device_code = ?", -1, &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_text(stmt, 1, device_code, -1, SQLITE_STATIC);
				sqlite3_step(stmt);
				sqlite3_finalize(stmt);
			}
			goto send;
		} else {
			pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"server_error\"}");
			goto send;
		}
	}

	pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"access_denied\"}");

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

static int
lws_auth_api_device_approve(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
			    struct per_session_data__auth_server *pss)
{
	char pl[1024 + LWS_PRE];
	int len;

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"CSRF validation failed\"}");
		goto send;
	}

	struct lws_jwt_auth *ja = auth_session_jwt(wsi, vhd);
	uint32_t uid = 0;
	if (ja) {
		uid = lws_jwt_auth_get_uid(ja);
		lws_jwt_auth_destroy(&ja);
	}

	if (!uid) {
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_session\"}");
		goto send;
	}

	const char *user_code = lws_spa_get_string(pss->spa, EP_USER_CODE);
	if (!user_code || !user_code[0]) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"missing_code\"}");
		goto send;
	}

	sqlite3_stmt *stmt;
	int found = 0;
	if (sqlite3_prepare_v2(vhd->db, "UPDATE device_codes SET status = 1, uid = ? WHERE user_code = ? AND status = 0", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		sqlite3_bind_text(stmt, 2, user_code, -1, SQLITE_STATIC);
		sqlite3_step(stmt);
		if (sqlite3_changes(vhd->db) > 0) {
			found = 1;
		}
		sqlite3_finalize(stmt);
	}

	if (found) {
		pss->http_response_code = HTTP_STATUS_OK;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"status\":\"ok\"}");
	} else {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid or expired code\"}");
	}

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

/*
 * POST /api/logout: tear the session down.
 *
 * This is the state-changing sibling of the GET /api/logout link
 * lws-login points a top-level navigation at.  Having a body, it can
 * carry -- and require -- the csrf double submit, so a third-party
 * page cannot force a logout with a scripted fetch or form post.  It is
 * what assets/auth.js uses, replacing the CSRF-free GET
 * /api/status?destroy=1 it used to fetch.
 */
static int
lws_auth_api_logout(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		    struct per_session_data__auth_server *pss)
{
	char hdr[AUTH_SERVER_CLEAR_COOKIES][AUTH_SERVER_CLEAR_COOKIE_SZ];
	char buf[AUTH_SERVER_RESP_HDR_SZ + LWS_PRE], pl[LWS_PRE + 64];
	uint8_t *start = (uint8_t *)buf + LWS_PRE, *p = start,
		*end = (uint8_t *)buf + sizeof(buf) - 1;
	size_t pl_len;

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		pl_len = (size_t)lws_snprintf(pl + LWS_PRE,
					      sizeof(pl) - LWS_PRE,
					      "{\"error\":\"CSRF validation "
					      "failed\"}");
		if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl,
					       pl_len + LWS_PRE) < 0)
			return -1;

		return send_auth_headers(wsi, pss, "application/json", NULL,
					 NULL);
	}

	auth_server_destroy_refresh_sessions(wsi, vhd);

	auth_server_clear_session_cookies(vhd, hdr);

	pss->http_response_code = HTTP_STATUS_OK;
	pl_len = (size_t)lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
				      "{\"destroy\":1}");

	/* no-store and clears the cookies: not compressed, as above */
	if (lws_http_compression_opt_out(wsi) ||
	    lws_add_http_common_headers(wsi, HTTP_STATUS_OK, "application/json",
					(lws_filepos_t)pl_len, &p, end) ||
	    lws_add_http_header_by_name(wsi, (unsigned char *)"Cache-Control:",
			(unsigned char *)"no-cache, no-store, must-revalidate",
			35, &p, end) ||
	    auth_server_add_clear_cookies(wsi, hdr, &p, end) ||
	    lws_finalize_write_http_header(wsi, start, &p, end)) {
		lwsl_wsi_err(wsi, "logout: unable to compose the response "
				  "header block with %d clearing cookies "
				  "(%d bytes used of %d)",
			     AUTH_SERVER_CLEAR_COOKIES,
			     (int)lws_ptr_diff(p, start),
			     (int)AUTH_SERVER_RESP_HDR_SZ);

		return -1;
	}

	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl,
				       pl_len + LWS_PRE) < 0)
		return -1;

	lws_callback_on_writable(wsi);

	return 0;
}

static int
lws_auth_api_forgot_password(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
			     struct per_session_data__auth_server *pss)
{
	const char *peer = pss->client_addr;
	char pl[1024 + LWS_PRE];
	const char *email;
	int len;
	sqlite3_stmt *stmt;
	uint32_t uid = 0;

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"CSRF validation failed\"}");
		goto send;
	}

	email = lws_spa_get_string(pss->spa, EP_EMAIL);

	if (!email || !email[0]) {
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Missing email parameter\"}");
		goto send;
	}

	if (sqlite3_prepare_v2(vhd->db, "SELECT uid FROM users WHERE username = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, email, -1, SQLITE_STATIC);
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			uid = (uint32_t)sqlite3_column_int(stmt, 0);
		}
		sqlite3_finalize(stmt);
	}

	if (uid) {
		int pending = 0;

		/* expired recovery rows are only ever deleted on a successful
		 * reset, so reap them here rather than let them accumulate */
		if (sqlite3_prepare_v2(vhd->db, "DELETE FROM password_recovery "
				       "WHERE expires <= ?", -1, &stmt,
				       NULL) == SQLITE_OK) {
			sqlite3_bind_int64(stmt, 1, (sqlite_int64)time(NULL));
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}

		if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM password_recovery WHERE uid = ? AND expires > ?", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_int(stmt, 1, (int)uid);
			sqlite3_bind_int64(stmt, 2, (sqlite_int64)time(NULL));
			if (sqlite3_step(stmt) == SQLITE_ROW)
				pending = 1;
			sqlite3_finalize(stmt);
		}

		if (!pending) {
			char token[64], token_b64[64];
			int tl;

			lws_get_random(vhd->context, token, 32);
			/*
			 * The token travels as a query argument of the mailed
			 * link: standard base64's '+' comes back from
			 * URLSearchParams as a space and '/' is not safe there
			 * either, so about half the links could never work.
			 * base64url, without the '=' padding, needs no escaping
			 */
			tl = lws_b64_encode_string_url(token, 32, token_b64,
						       sizeof(token_b64));
			lws_explicit_bzero(token, sizeof(token));
			if (tl <= 0)
				goto done_mail;
			while (tl && token_b64[tl - 1] == '=')
				token_b64[--tl] = '\0';

			uint64_t expires = (uint64_t)time(NULL) + (15 * 60);

			if (sqlite3_prepare_v2(vhd->db, "INSERT INTO password_recovery (token, uid, expires) VALUES (?, ?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_text(stmt, 1, token_b64, -1, SQLITE_STATIC);
				sqlite3_bind_int(stmt, 2, (int)uid);
				sqlite3_bind_int64(stmt, 3, (sqlite_int64)expires);
				if (sqlite3_step(stmt) == SQLITE_DONE) {
					if (vhd->smtp) {
						char url[512], mbody[1024];
						/* the UI lives at the root of the auth vhost */
						lws_snprintf(url, sizeof(url), "https://%s/?reset_token=%s", lws_get_vhost_name(vhd->vhost), token_b64);
						lws_snprintf(mbody, sizeof(mbody), "To reset your password, click this link within 15 minutes:\n%s\nIf you did not request this, please ignore it.", url);
						lws_smtp_email_t payload;
						memset(&payload, 0, sizeof(payload));
						payload.from = vhd->email_from;
						payload.to = email;
						payload.subject = "Password Recovery";
						payload.body = mbody;
						if (lws_smtpc_queue(vhd->smtp, &payload,
								    NULL, NULL))
							lwsl_vhost_err(vhd->vhost,
								"failed to queue recovery mail");
					}
				}
				sqlite3_finalize(stmt);
			}
		}
	}

done_mail:
	pss->http_response_code = HTTP_STATUS_OK;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"status\":\"If an account exists, a recovery link has been sent.\"}");

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;
	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

static int
lws_auth_api_reset_password(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
			    struct per_session_data__auth_server *pss)
{
	const char *peer = pss->client_addr;
	char pl[1024 + LWS_PRE];
	const char *token, *new_password;
	int len;
	sqlite3_stmt *stmt;
	uint32_t uid = 0;

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"CSRF validation failed\"}");
		goto send;
	}

	token = lws_spa_get_string(pss->spa, EP_RESET_TOKEN);
	new_password = lws_spa_get_string(pss->spa, EP_NEW_PASS);

	if (!token || !token[0] || !new_password || strlen(new_password) < 8) {
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid token or password too short (min 8 chars)\"}");
		goto send;
	}

	if (sqlite3_prepare_v2(vhd->db, "SELECT uid FROM password_recovery WHERE token = ? AND expires > ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, token, -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt, 2, (sqlite_int64)time(NULL));
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			uid = (uint32_t)sqlite3_column_int(stmt, 0);
		}
		sqlite3_finalize(stmt);
	}

	if (!uid) {
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid or expired reset token\"}");
		goto send;
	}

	uint8_t salt[16], hash[64];
	char salt_hex[33], hash_hex[129];

	lws_get_random(vhd->context, salt, sizeof(salt));
	lws_b64_encode_string((char *)salt, sizeof(salt), salt_hex, sizeof(salt_hex));

	if (!pbkdf2_sha512(new_password, salt_hex, 100000, hash)) {

		lws_genhash_render(LWS_GENHASH_TYPE_SHA512, hash, hash_hex, sizeof(hash_hex));

		if (sqlite3_prepare_v2(vhd->db, "UPDATE users SET password_hash = ?, salt = ?, session_epoch = session_epoch + 1 WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_text(stmt, 1, hash_hex, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 2, salt_hex, -1, SQLITE_STATIC);
			sqlite3_bind_int(stmt, 3, (int)uid);
			if (sqlite3_step(stmt) == SQLITE_DONE) {
				sqlite3_stmt *del_stmt;

				sqlite3_finalize(stmt);
				/* the epoch moved: an open admin ws of his closes */
				auth_admin_ws_recheck_all(vhd);

				if (sqlite3_prepare_v2(vhd->db, "DELETE FROM auth_sessions WHERE uid = ?", -1, &del_stmt, NULL) == SQLITE_OK) {
					sqlite3_bind_int(del_stmt, 1, (int)uid);
					sqlite3_step(del_stmt);
					sqlite3_finalize(del_stmt);
				}
				if (sqlite3_prepare_v2(vhd->db, "DELETE FROM password_recovery WHERE token = ?", -1, &del_stmt, NULL) == SQLITE_OK) {
					sqlite3_bind_text(del_stmt, 1, token, -1, SQLITE_STATIC);
					sqlite3_step(del_stmt);
					sqlite3_finalize(del_stmt);
				}

				if (sqlite3_prepare_v2(vhd->db, "SELECT username FROM users WHERE uid = ?", -1, &del_stmt, NULL) == SQLITE_OK) {
					sqlite3_bind_int(del_stmt, 1, (int)uid);
					if (sqlite3_step(del_stmt) == SQLITE_ROW &&
					    sqlite3_column_text(del_stmt, 0))
						auth_account_clear_strikes(vhd,
							(const char *)sqlite3_column_text(del_stmt, 0));
					sqlite3_finalize(del_stmt);
				}

				pss->http_response_code = HTTP_STATUS_OK;
				len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"status\":\"Password updated successfully. Please log in.\"}");
				goto send;
			}
			sqlite3_finalize(stmt);
		}
	}

	pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Internal Error\"}");

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;
	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

/*
 * Rows a logged-in account adds with its requests (G-651).
 *
 * Every /api/authorize by a session holder, and every delegate login, issues
 * an oauth_codes row living AUTH_CODE_VALIDITY_SECS, and every /api/token and
 * login mints an auth_sessions row living refresh-validity-secs.  Nothing
 * else limits how many one account can ask for, so it keeps at most
 * AUTH_CODES_PER_UID codes and AUTH_SESSIONS_PER_UID refresh sessions: its
 * expired rows go first, and then issuing one more evicts its oldest (the
 * soonest to expire).  So the newest always works, and what is evicted is
 * the code of a login abandoned some time ago, or the refresh session of the
 * device that logged in longest ago.
 *
 * Expired rows of every account are also swept every
 * AUTH_SWEEP_INTERVAL_SECS, which is all that reaps them for an account that
 * makes no more requests.  No one pass deletes more than AUTH_SWEEP_ROWS rows
 * from a table, since it runs on the event loop: when one does, the next pass
 * comes a second later instead.
 */
#define AUTH_CODE_VALIDITY_SECS		60
#define AUTH_CODES_PER_UID		16
#define AUTH_SESSIONS_PER_UID		64
#define AUTH_SWEEP_INTERVAL_SECS	30
#define AUTH_SWEEP_ROWS			256

typedef struct auth_uid_rows {
	const char			*expired; /* ?1 uid, ?2 now, ?3 limit */
	const char			*count;   /* ?1 uid */
	const char			*oldest;  /* ?1 uid, ?2 limit */
	int				max;
} auth_uid_rows_t;

static const auth_uid_rows_t auth_codes_rows = {
	"DELETE FROM oauth_codes WHERE rowid IN (SELECT rowid FROM "
		"oauth_codes WHERE uid = ?1 AND expires <= ?2 LIMIT ?3)",
	"SELECT COUNT(*) FROM oauth_codes WHERE uid = ?1",
	"DELETE FROM oauth_codes WHERE rowid IN (SELECT rowid FROM "
		"oauth_codes WHERE uid = ?1 ORDER BY expires, rowid LIMIT ?2)",
	AUTH_CODES_PER_UID
}, auth_sessions_rows = {
	"DELETE FROM auth_sessions WHERE rowid IN (SELECT rowid FROM "
		"auth_sessions WHERE uid = ?1 AND expires <= ?2 LIMIT ?3)",
	"SELECT COUNT(*) FROM auth_sessions WHERE uid = ?1",
	"DELETE FROM auth_sessions WHERE rowid IN (SELECT rowid FROM "
		"auth_sessions WHERE uid = ?1 ORDER BY expires, rowid "
		"LIMIT ?2)",
	AUTH_SESSIONS_PER_UID
};

/* every table whose rows carry an expiry: ?1 now, ?2 limit (-1: none) */
static const char * const auth_sweep_sql[] = {
	"DELETE FROM oauth_codes WHERE rowid IN (SELECT rowid FROM "
		"oauth_codes WHERE expires <= ?1 LIMIT ?2)",
	"DELETE FROM auth_sessions WHERE rowid IN (SELECT rowid FROM "
		"auth_sessions WHERE expires <= ?1 LIMIT ?2)",
	"DELETE FROM device_codes WHERE rowid IN (SELECT rowid FROM "
		"device_codes WHERE expires <= ?1 LIMIT ?2)",
	"DELETE FROM password_recovery WHERE rowid IN (SELECT rowid FROM "
		"password_recovery WHERE expires <= ?1 LIMIT ?2)",
	"DELETE FROM registrations WHERE rowid IN (SELECT rowid FROM "
		"registrations WHERE expires <= ?1 LIMIT ?2)",
	"DELETE FROM bans WHERE rowid IN (SELECT rowid FROM "
		"bans WHERE banned_until <= ?1 LIMIT ?2)",
};

/*
 * Run sql with the integers in args bound to its parameters in order.  For a
 * statement returning a row, returns its first column; otherwise the number
 * of rows it changed.  -1 on failure.
 */
static int
auth_db_run(sqlite3 *db, const char *sql, int nargs, const sqlite_int64 *args)
{
	sqlite3_stmt *stmt;
	int n, rc;

	if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;

	for (n = 0; n < nargs; n++)
		sqlite3_bind_int64(stmt, n + 1, args[n]);

	rc = sqlite3_step(stmt);
	if (rc == SQLITE_ROW)
		n = sqlite3_column_int(stmt, 0);
	else
		n = rc == SQLITE_DONE ? sqlite3_changes(db) : -1;
	sqlite3_finalize(stmt);

	return n;
}

/*
 * One write transaction for the reaping and the insert of a request, so it
 * costs one commit and not one per statement
 */
static int
auth_db_begin(struct per_vhost_data__auth_server *vhd)
{
	if (sqlite3_exec(vhd->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) ==
								SQLITE_OK)
		return 0;

	lwsl_vhost_err(vhd->vhost, "%s: %s", __func__, sqlite3_errmsg(vhd->db));

	return 1;
}

static int
auth_db_end(struct per_vhost_data__auth_server *vhd, int ok)
{
	if (ok && sqlite3_exec(vhd->db, "COMMIT", NULL, NULL, NULL) ==
								SQLITE_OK)
		return 0;

	if (ok)
		lwsl_vhost_err(vhd->vhost, "%s: %s", __func__,
			       sqlite3_errmsg(vhd->db));
	sqlite3_exec(vhd->db, "ROLLBACK", NULL, NULL, NULL);

	return 1;
}

/*
 * At init, the live bans from the table, at most AUTH_SERVER_MAX_BANS of
 * them, the ones that run longest.  A ban recorded on a whole IPv6 address
 * before bans were per /64 carries over to its /64, and several such rows
 * become the one ban.  Then the table is rewritten to hold just those.
 */
static void
auth_bans_load(struct per_vhost_data__auth_server *vhd)
{
	uint64_t now = (uint64_t)time(NULL);
	char key[AUTH_HOST_KEY_LEN];
	auth_server_ban_t *ban;
	sqlite3_stmt *stmt;
	const char *bip;

	if (auth_db_begin(vhd))
		return;

	/* longest first, so each is added at the head */

	if (sqlite3_prepare_v2(vhd->db, "SELECT ip, banned_until FROM bans "
			       "WHERE banned_until > ? ORDER BY banned_until "
			       "DESC", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int64(stmt, 1, (sqlite_int64)now);
		while (lws_dll2_count(&vhd->ip_bans) < AUTH_SERVER_MAX_BANS &&
		       sqlite3_step(stmt) == SQLITE_ROW) {
			bip = (const char *)sqlite3_column_text(stmt, 0);
			if (!bip)
				continue;
			auth_host_key(bip, key, sizeof(key));
			if (auth_ban_find(vhd, key))
				continue; /* it already has a longer one */

			ban = malloc(sizeof(*ban));
			if (!ban)
				break;
			memset(ban, 0, sizeof(*ban));
			lws_strncpy(ban->ip, key, sizeof(ban->ip));
			ban->banned_until = (uint64_t)
					sqlite3_column_int64(stmt, 1);
			lws_dll2_add_head(&ban->list, &vhd->ip_bans);
		}
		sqlite3_finalize(stmt);
	}

	auth_db_run(vhd->db, "DELETE FROM bans", 0, NULL);

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->ip_bans)) {
		ban = lws_container_of(d, auth_server_ban_t, list);

		if (sqlite3_prepare_v2(vhd->db, "INSERT INTO bans (ip, "
				       "banned_until) VALUES (?, ?)", -1,
				       &stmt, NULL) == SQLITE_OK) {
			sqlite3_bind_text(stmt, 1, ban->ip, -1, SQLITE_STATIC);
			sqlite3_bind_int64(stmt, 2,
					   (sqlite_int64)ban->banned_until);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
		}
	} lws_end_foreach_dll(d);

	auth_db_end(vhd, 1);

	if (lws_dll2_count(&vhd->ip_bans))
		lwsl_vhost_notice(vhd->vhost, "%s: %d active bans",
				  __func__, (int)lws_dll2_count(&vhd->ip_bans));
}

/*
 * Inside a transaction, before uid gets one more row: reap its expired rows,
 * and if it still holds t->max or more, evict its oldest
 */
static int
auth_uid_make_room(struct per_vhost_data__auth_server *vhd,
		   const auth_uid_rows_t *t, uint32_t uid)
{
	sqlite_int64 a[3] = { (sqlite_int64)uid, (sqlite_int64)time(NULL),
			      AUTH_SWEEP_ROWS };
	int held;

	if (auth_db_run(vhd->db, t->expired, 3, a) < 0)
		return 1;

	held = auth_db_run(vhd->db, t->count, 1, a);
	if (held < 0)
		return 1;

	if (held < t->max)
		return 0;

	/*
	 * Normally exactly one.  A database grown before there was a limit
	 * comes down to it a pass at a time
	 */
	held = held - t->max + 1;
	a[1] = held < AUTH_SWEEP_ROWS ? held : AUTH_SWEEP_ROWS;

	return auth_db_run(vhd->db, t->oldest, 2, a) < 0;
}

/*
 * Issue an authorization code for uid, as /api/authorize and the delegate
 * login do, into code_out (>= 65 chars), for the session that logged in at
 * auth_time: /api/token mints for that session, not a new one.  Returns 0 if
 * it was stored.
 */
static int
auth_code_issue(struct per_vhost_data__auth_server *vhd, uint32_t uid,
		uint64_t auth_time, const char *client_id,
		const char *redirect_uri, const char *code_challenge,
		const char *code_challenge_method, char *code_out)
{
	sqlite3_stmt *stmt;
	uint8_t rnd[32];
	int ok = 0;

	lws_get_random(vhd->context, rnd, sizeof(rnd));
	lws_hex_from_byte_array(rnd, sizeof(rnd), code_out, 65);

	if (auth_db_begin(vhd))
		return 1;

	if (!auth_uid_make_room(vhd, &auth_codes_rows, uid) &&
	    sqlite3_prepare_v2(vhd->db, "INSERT INTO oauth_codes (code, "
			       "client_id, uid, redirect_uri, expires, "
			       "code_challenge, code_challenge_method, "
			       "auth_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			       -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, code_out, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 2, client_id, -1, SQLITE_STATIC);
		sqlite3_bind_int(stmt, 3, (int)uid);
		sqlite3_bind_text(stmt, 4, redirect_uri, -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt, 5, (sqlite_int64)time(NULL) +
					    AUTH_CODE_VALIDITY_SECS);
		sqlite3_bind_text(stmt, 6, code_challenge ? code_challenge : "",
				  -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 7, code_challenge_method ?
					   code_challenge_method : "", -1,
				  SQLITE_STATIC);
		sqlite3_bind_int64(stmt, 8, (sqlite_int64)auth_time);
		ok = sqlite3_step(stmt) == SQLITE_DONE;
		sqlite3_finalize(stmt);
	}

	return auth_db_end(vhd, ok);
}

/*
 * Reap expired rows from every table that has them, at most limit (-1: all)
 * from each.  Returns 1 if a table may have more.
 */
static int
auth_sweep_expired(struct per_vhost_data__auth_server *vhd, sqlite_int64 limit)
{
	sqlite_int64 a[2] = { (sqlite_int64)time(NULL), limit };
	int more = 0, n;
	size_t t;

	if (auth_db_begin(vhd))
		return 0;

	for (t = 0; t < LWS_ARRAY_SIZE(auth_sweep_sql); t++) {
		n = auth_db_run(vhd->db, auth_sweep_sql[t], 2, a);
		if (limit > 0 && n >= limit)
			more = 1;
	}

	auth_db_end(vhd, 1);

	return more;
}

static void
auth_sweep_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__auth_server *vhd = lws_container_of(sul,
			struct per_vhost_data__auth_server, sul_sweep);
	int more = auth_sweep_expired(vhd, AUTH_SWEEP_ROWS);

	auth_bans_expire(vhd, (uint64_t)time(NULL));

	lws_sul_schedule(vhd->context, 0, &vhd->sul_sweep, auth_sweep_cb,
			 more ? LWS_US_PER_SEC :
				AUTH_SWEEP_INTERVAL_SECS * LWS_US_PER_SEC);
}

/*
 * Mint a fresh long-term refresh session for `uid`, for the session that
 * logged in at auth_time: generate a random code, insert an `auth_sessions`
 * row carrying auth_time and expiring at now + refresh_token_validity_secs, or
 * when the session reaches max-session-secs if that is sooner,
 * and return the raw code in refresh_code_out (caller-owned buffer, >=65 chars)
 * so it can be placed in the /api/token JSON for the delegate flow.  If
 * refresh_hdr_out is non-NULL, also format the auth_refresh_session Set-Cookie
 * into it (used by the native/direct login path, which sets the cookie on the
 * auth server's own host); the delegate path passes NULL and sets the cookie
 * itself on the app host.
 *
 * The account keeps at most AUTH_SESSIONS_PER_UID of them: minting one more
 * ends its oldest.
 *
 * Returns 1 on success (code minted), 0 if refresh is disabled
 * (refresh_token_validity_secs == 0), the session has ended, or the DB insert
 * failed.
 */
static int
lws_auth_mint_refresh(struct per_vhost_data__auth_server *vhd, uint32_t uid,
		      uint64_t auth_time, char *refresh_code_out,
		      char *refresh_hdr_out)
{
	sqlite3_stmt *stmt;
	uint8_t r_rnd[32];
	uint64_t r_life;
	int ok = 0;

	if (vhd->refresh_token_validity_secs == 0)
		return 0;

	r_life = auth_session_life(vhd, auth_time,
				   vhd->refresh_token_validity_secs);
	if (!r_life)
		return 0;

	lws_get_random(vhd->context, r_rnd, 32);
	lws_hex_from_byte_array(r_rnd, 32, refresh_code_out, 65);

	if (auth_db_begin(vhd))
		return 0;

	if (!auth_uid_make_room(vhd, &auth_sessions_rows, uid) &&
	    sqlite3_prepare_v2(vhd->db, "INSERT INTO auth_sessions "
			       "(session_id, uid, expires, auth_time) VALUES "
			       "(?, ?, ?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, refresh_code_out, -1, SQLITE_STATIC);
		sqlite3_bind_int(stmt, 2, (int)uid);
		sqlite3_bind_int64(stmt, 3, (sqlite_int64)
					((uint64_t)time(NULL) + r_life));
		sqlite3_bind_int64(stmt, 4, (sqlite_int64)auth_time);
		ok = sqlite3_step(stmt) == SQLITE_DONE;
		sqlite3_finalize(stmt);
	}

	if (auth_db_end(vhd, ok))
		return 0;

	if (refresh_hdr_out &&
	    lws_http_cookie_compose(refresh_hdr_out, LWS_SSO_MAX_COOKIE,
				    "auth_refresh_session", refresh_code_out,
				    vhd->cookie_domain, r_life, NULL) < 0) {
		/*
		 * F-048: fail closed rather than emit a truncated attribute
		 * tail; callers gate on refresh_hdr_out[0], so the refresh
		 * cookie is simply skipped (the code stays in the JSON body
		 * for the delegate flow)
		 */
		lwsl_err("auth-server: auth_refresh_session Set-Cookie "
			 "too large for the composed buffer (domain %d)",
			 (int)strlen(vhd->cookie_domain));
		refresh_hdr_out[0] = '\0';
	}

	return 1;
}

static int
lws_auth_api_login(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		   struct per_session_data__auth_server *pss)
{
	const char *peer = pss->client_addr;
	char jwt[1024], pl[1024 + LWS_PRE];
	const char *user, *pass;
	int len, users_empty = 0, kdf_spent = 0, logged_in = 0, totp_asked = 0,
	    totp_passed = 0;
	char cookie_hdr[LWS_SSO_MAX_COOKIE] = {0};
	char refresh_hdr[LWS_SSO_MAX_COOKIE] = {0};

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"CSRF validation failed\"}");
		goto send;
	}

	user = lws_spa_get_string(pss->spa, EP_USER);
	pass = lws_spa_get_string(pss->spa, EP_PASS);
	const char *totp_code_str = lws_spa_get_string(pss->spa, EP_TOTP);
        sqlite3_stmt *stmt_chk, *stmt;
        size_t jwt_len = sizeof(jwt);
        char totp_secret[64] = {0};
        uint32_t uid = 0;

        if (sqlite3_prepare_v2(vhd->db, "SELECT COUNT(*) FROM users", -1,
				   &stmt_chk, NULL) == SQLITE_OK) {
		if (sqlite3_step(stmt_chk) == SQLITE_ROW &&
			sqlite3_column_int(stmt_chk, 0) == 0) {
			users_empty = 1;
		}
		sqlite3_finalize(stmt_chk);
	}

	if (users_empty) {
		lwsl_info("login rejected (database completely empty)\n");
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
                len = lws_snprintf(
                    pl + LWS_PRE, sizeof(pl) - LWS_PRE,
                    "{\"error\":\"Network uninitialized. Click 'Register here' "
                    "below to bootstrap the Administrator account.\"}");
                goto send;
        }

	if (!user || !pass) {
		lwsl_err("%s: Missing user or pass parameter\n", __func__);
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Missing parameter\"}");
		goto send;
	}

	/*
	 * Apply the limiter *before* the KDF, not only after it.  Each
	 * credential check is 100000 HMAC-SHA512 rounds run inline on the
	 * single event loop thread, so an unauthenticated peer could aim tens
	 * of ms of stall per small POST at the whole process while the only
	 * brake -- the 5-strike ban -- was still three failures away.  Once an
	 * address has accrued strikes, make it wait for them to decay rather
	 * than spend more CPU on it.
	 *
	 * (The KDF really belongs off the event loop thread, on the lws
	 * threadpool, with the login response completed from the worker; that
	 * is a larger change than this fix.)
	 */
	if (auth_peer_strikes(vhd, peer) >= 3) {
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
		char plog[LWS_PEER_DESC_LEN + 64];

		lwsl_wsi_notice(wsi, "%s: %s rate limited before KDF", __func__,
				auth_peer_log(wsi, peer, plog, sizeof(plog)));
#endif
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_SERVICE_UNAVAILABLE;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Too many attempts, try again shortly\"}");
		goto send;
	}

	/*
	 * The same brake per account: eight wrong passwords for one name,
	 * from however many addresses, and its logins wait for the strikes
	 * to decay (one per 120 s) before the KDF is spent on them again
	 */
	if (auth_account_strikes(vhd, user) >= 8) {
		lwsl_wsi_notice(wsi, "%s: account rate limited before KDF",
				__func__);
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_SERVICE_UNAVAILABLE;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Too many attempts, try again shortly\"}");
		goto send;
	}

	/* and whoever is asking, the KDF may only take so much of the loop */
	if (auth_kdf_budget_take(vhd)) {
		lwsl_wsi_notice(wsi, "%s: KDF budget exhausted", __func__);
		pss->http_response_code = HTTP_STATUS_SERVICE_UNAVAILABLE;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Too many attempts, try again shortly\"}");
		goto send;
	}

	/*
	 * From here the request has spent a token of the KDF budget, which is
	 * shared by every login and registration on the vhost.  Unless it ends
	 * in a completed login, it costs its host a strike at send: not only
	 * a wrong password or code, but also a right password without the
	 * authenticator code, or one with a redirect we refuse.  Otherwise a
	 * host knowing any one account's password could spend the whole
	 * budget, at no cost to itself, and deny every other login (G-138).
	 * The second factor flow's first step holds its strike aside, dropped
	 * if the second step completes the login from the same host in time
	 * and landing on the host if not (G-223, G-652, see
	 * auth_2fa_pending_add()).
	 */
	kdf_spent = 1;

	if (lws_auth_check_credentials(vhd, user, pass, &uid)) {
		lwsl_err("%s: Validation failed for user '%s'\n", __func__, user);
		lwsl_info("login bad credentials\n");
		/* uid is only filled in for a name that is an account */
		auth_account_record_strike(vhd, user, !!uid);
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Validation failed\"}");
		goto send;
	}

	lwsl_user("%s: User '%s' validated successfully (uid %u)\n", __func__, user, uid);

	const char *query = "SELECT totp_secret FROM users WHERE uid = ?";

	if (sqlite3_prepare_v2(vhd->db, query, -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			const char *stored_totp = (const char *)sqlite3_column_text(stmt, 0);
			if (stored_totp && stored_totp[0])
				lws_strncpy(totp_secret, stored_totp, sizeof(totp_secret));
		}
		sqlite3_finalize(stmt);
	}

	const char *client_id = lws_spa_get_string(pss->spa, EP_CLIENT_ID);
	const char *redirect_uri = lws_spa_get_string(pss->spa, EP_REDIRECT_URI);

	if (totp_secret[0]) {
		if (!totp_code_str || !totp_code_str[0]) {
			lwsl_info("login missing TOTP\n");
			pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
			pss->totp_required = 1;
			totp_asked = 1;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Authenticator Code Required\"}");
			goto send;
		}

		uint64_t matched_t = 0;
		uint32_t code;
		size_t cn;

		/*
		 * Both TOTP codes and backup codes are exactly six decimal
		 * digits.  atoi() of anything else silently yields 0, ie the
		 * code "000000" was tested instead of the submission being
		 * rejected; validate the shape explicitly first.
		 */
		for (cn = 0; cn < 7 && totp_code_str[cn]; cn++)
			if (totp_code_str[cn] < '0' || totp_code_str[cn] > '9')
				break;

		/*
		 * Every second factor failure counts against the account too:
		 * once the password is known, the code and the backup codes
		 * are what is being guessed, from however many hosts
		 */
		if (cn != 6 || totp_code_str[6]) {
			auth_account_record_strike(vhd, user, 1);
			lwsl_info("login malformed TOTP\n");
			pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid Authenticator Code\"}");
			goto send;
		}

		code = (uint32_t)atoi(totp_code_str);
		if (!lws_auth_totp_verify(totp_secret, code, &matched_t)) {
			uint64_t last = 0;

			/*
			 * RFC 6238 5.2: a code must be accepted once only.
			 * Nothing recorded consumption, so a code seen once
			 * (shoulder-surfed, phished via a proxy, read out of
			 * a logged form post) stayed valid for the whole +-1
			 * window.  Remember the highest counter accepted for
			 * this uid and refuse anything not strictly newer.
			 */
			if (sqlite3_prepare_v2(vhd->db, "SELECT totp_last FROM "
					       "users WHERE uid = ?", -1, &stmt,
					       NULL) == SQLITE_OK) {
				sqlite3_bind_int(stmt, 1, (int)uid);
				if (sqlite3_step(stmt) == SQLITE_ROW)
					last = (uint64_t)sqlite3_column_int64(stmt, 0);
				sqlite3_finalize(stmt);
			}

			if (matched_t <= last) {
				auth_account_record_strike(vhd, user, 1);
				lwsl_notice("%s: uid %u replayed TOTP counter "
					    "%llu\n", __func__, uid,
					    (unsigned long long)matched_t);
				pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
				len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid Authenticator Code\"}");
				goto send;
			}

			if (sqlite3_prepare_v2(vhd->db, "UPDATE users SET "
					       "totp_last = ? WHERE uid = ?", -1,
					       &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_int64(stmt, 1, (sqlite_int64)matched_t);
				sqlite3_bind_int(stmt, 2, (int)uid);
				sqlite3_step(stmt);
				sqlite3_finalize(stmt);
			}
		} else {
			int backup_ok = 0;
			if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM backup_codes WHERE uid = ? AND code = ? AND used = 0", -1, &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_int(stmt, 1, (int)uid);
				sqlite3_bind_text(stmt, 2, totp_code_str, -1, SQLITE_STATIC);
				if (sqlite3_step(stmt) == SQLITE_ROW)
					backup_ok = 1;
				sqlite3_finalize(stmt);
			}
			if (backup_ok) {
				if (sqlite3_prepare_v2(vhd->db, "UPDATE backup_codes SET used = 1 WHERE uid = ? AND code = ?", -1, &stmt, NULL) == SQLITE_OK) {
					sqlite3_bind_int(stmt, 1, (int)uid);
					sqlite3_bind_text(stmt, 2, totp_code_str, -1, SQLITE_STATIC);
					sqlite3_step(stmt);
					sqlite3_finalize(stmt);
				}
				lwsl_notice("%s: User %u consumed a backup code\n", __func__, uid);
			} else {
				auth_account_record_strike(vhd, user, 1);
				lwsl_info("login bad TOTP\n");
				pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
				len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid Authenticator Code\"}");
				goto send;
			}
		}

		totp_passed = 1;
	}

	auth_account_clear_strikes(vhd, user);

	/*
	 * This is the login: everything minted below starts a new session, and
	 * renewals of it carry this time on, see auth_session_end()
	 */
	uint64_t login_time = (uint64_t)time(NULL);

	/* Emulate OAuth2 whitelist logic for native SSO redirect_uri requests */
	if ((!client_id || !client_id[0]) && redirect_uri && redirect_uri[0]) {
		if (!auth_verify_redirect_uri(vhd, NULL, redirect_uri)) {
			pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Untrusted redirect URI\"}");
			goto send;
		}
	}

	/* If this is an OAuth2 delegate login (i.e. has client_id/redirect_uri) */
	if (client_id && client_id[0] && redirect_uri && redirect_uri[0]) {
		const char *state = lws_spa_get_string(pss->spa, EP_STATE);
		const char *code_challenge = lws_spa_get_string(pss->spa, EP_CODE_CHALLENGE);
		const char *code_challenge_method = lws_spa_get_string(pss->spa, EP_CODE_CHALLENGE_METHOD);
		int client_valid = auth_verify_redirect_uri(vhd, client_id, redirect_uri);

		if (!client_valid) {
			pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid client_id or redirect_uri\"}");
			goto send;
		}

		char code[65];

		if (auth_code_issue(vhd, uid, login_time, client_id,
				    redirect_uri, code_challenge,
				    code_challenge_method, code)) {
			pss->http_response_code =
					HTTP_STATUS_INTERNAL_SERVER_ERROR;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
					   "{\"error\":\"Internal Error\"}");
			goto send;
		}

		pss->http_response_code = HTTP_STATUS_OK;
		logged_in = 1;
		char host[128] = {0}, enc_state[384];
		char rurl[768], jurl[1024];

		lws_hdr_copy(wsi, host, sizeof(host), WSI_TOKEN_HOST);
		auth_sanitise_host(host, sizeof(host), vhd->auth_domain);

		/*
		 * state comes from the lws_spa, which -- unlike the urlarg
		 * parser -- does no filtering at all, and it is replayed into
		 * a URL that is itself a JSON string value.  So percent-encode
		 * it (a raw '&' or '#' would otherwise reshape or truncate the
		 * query the browser is sent to, defeating the iss mix-up
		 * defence of RFC 9207), and JSON-escape the finished URL (a
		 * raw '"' would otherwise break out of the JSON the login page
		 * parses).  This is the treatment the anonymous /authorize
		 * branch already documents and applies.
		 */
		lws_urlencode(enc_state, state ? state : "", (int)sizeof(enc_state));

		const char *delim = strchr(redirect_uri, '?') ? "&" : "?";
		if (state && state[0])
			lws_snprintf(rurl, sizeof(rurl), "%s%scode=%s&state=%s&iss=https%%3A%%2F%%2F%s", redirect_uri, delim, code, enc_state, host);
		else
			lws_snprintf(rurl, sizeof(rurl), "%s%scode=%s&iss=https%%3A%%2F%%2F%s", redirect_uri, delim, code, host);

		lws_json_purify(jurl, rurl, (int)sizeof(jurl), NULL);
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"redirect\":\"%s\"}", jurl);

		/*
		 * The delegate login is still a login on the auth server's
		 * own origin: plant the same auth_session JWT cookie and
		 * long-term auth_refresh_session the native branch does.
		 * Without these, the user authenticates, the oauth2 code
		 * flow completes -- and the auth server immediately forgets
		 * them: the next /api/authorize can neither see a session
		 * nor fall back to a refresh session, and the app-side
		 * .lws-login-refresh BFF has no auth_refresh_session to
		 * forward, so the user must do a full credential (and TOTP)
		 * login again every time the 1h app JWT expires.
		 */
		if (lws_auth_generate_token(vhd, user, uid, login_time, peer,
					    jwt, &jwt_len)) {
			lwsl_wsi_err(wsi, "%s: delegate login: session "
				     "token generation failed (uid %u)",
				     __func__, uid);
		} else {
			if (vhd->cookie_name[0] &&
			    lws_http_cookie_compose(cookie_hdr,
						    sizeof(cookie_hdr),
						    vhd->cookie_name, jwt,
						    vhd->cookie_domain,
						    auth_session_life(vhd,
							login_time,
							vhd->jwt_validity_secs),
						    NULL) < 0) {
				/* F-048: fail closed, never a truncated tail */
				lwsl_wsi_err(wsi, "%s: %s Set-Cookie too "
					     "large for the composed buffer "
					     "(token %d, domain %d)",
					     __func__, vhd->cookie_name,
					     (int)strlen(jwt),
					     (int)strlen(vhd->cookie_domain));
				cookie_hdr[0] = '\0';
			}

			if (vhd->refresh_token_validity_secs > 0) {
				char refresh_code[65];
				lws_auth_mint_refresh(vhd, uid, login_time,
						      refresh_code,
						      refresh_hdr);
			}
		}
		goto send;
	}

	/* Fallback / Native mode: generate direct JWT */
	if (!lws_auth_generate_token(vhd, user, uid, login_time, peer, jwt,
				     &jwt_len)) {
		pss->http_response_code = HTTP_STATUS_OK;
		logged_in = 1;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"token\":\"%s\"}", jwt);
		if (vhd->cookie_name[0] &&
		    lws_http_cookie_compose(cookie_hdr, sizeof(cookie_hdr),
					    vhd->cookie_name, jwt,
					    vhd->cookie_domain,
					    auth_session_life(vhd, login_time,
						vhd->jwt_validity_secs),
					    NULL) < 0) {
			/* F-048: fail closed, never a truncated tail */
			lwsl_wsi_err(wsi, "%s: %s Set-Cookie too large "
				     "for the composed buffer (token %d, "
				     "domain %d)", __func__, vhd->cookie_name,
				     (int)strlen(jwt),
				     (int)strlen(vhd->cookie_domain));
			cookie_hdr[0] = '\0';
		}

		if (vhd->refresh_token_validity_secs > 0) {
			char refresh_code[65];
			lws_auth_mint_refresh(vhd, uid, login_time,
					      refresh_code, refresh_hdr);
		}

		goto send;
        }

	lwsl_info("login token generation failed, dropping conn.\n");
	pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Internal Error\"}");

send:
	/*
	 * a first step waiting for its second holds its strike on the side,
	 * see auth_2fa_pending_add()
	 */
	if (kdf_spent && !logged_in &&
	    (!totp_asked || !auth_2fa_pending_add(vhd, wsi, peer, user)))
		auth_record_strike(vhd, wsi, peer);
	if (logged_in && totp_passed)
		auth_2fa_pending_settle(vhd, peer, user);

	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", cookie_hdr[0] ? cookie_hdr : NULL, refresh_hdr[0] ? refresh_hdr : NULL);
}

static int
lws_auth_api_token(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		   struct per_session_data__auth_server *pss)
{
	char jwt[1024], pl[1280 + LWS_PRE];
	const char *grant_type = lws_spa_get_string(pss->spa, EP_GRANT_TYPE);
	const char *code = lws_spa_get_string(pss->spa, EP_CODE);
	const char *client_id = lws_spa_get_string(pss->spa, EP_CLIENT_ID);
	const char *redirect_uri = lws_spa_get_string(pss->spa, EP_REDIRECT_URI);
	const char *client_secret = lws_spa_get_string(pss->spa, EP_CLIENT_SECRET);
	const char *code_verifier = lws_spa_get_string(pss->spa, EP_CODE_VERIFIER);
        sqlite3_stmt *stmt;
        int len, valid_client = 0;

        if (!grant_type || strcmp(grant_type, "authorization_code")) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"unsupported_grant_type\"}");
		goto send;
	}

	if (!code || !client_id || !redirect_uri) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_request\"}");
		goto send;
	}

	if (sqlite3_prepare_v2(vhd->db, "SELECT client_secret_hash FROM oauth_clients WHERE client_id = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, client_id, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			const char *stored_secret = (const char *)sqlite3_column_text(stmt, 0);
			const char *cs = client_secret ? client_secret : "";
			
			/* F-97: Hash the incoming client_secret with SHA-256 */
			struct lws_genhash_ctx hctx;
			uint8_t hash[32];
			char cs_hash_hex[65] = {0};
			
			if (!lws_genhash_init(&hctx, LWS_GENHASH_TYPE_SHA256) &&
			    !lws_genhash_update(&hctx, cs, strlen(cs)) &&
			    !lws_genhash_destroy(&hctx, hash)) {
				
				lws_hex_from_byte_array(hash, 32, cs_hash_hex, sizeof(cs_hash_hex));
				
				if (stored_secret && strlen(stored_secret) == strlen(cs_hash_hex) && 
				    !lws_timingsafe_bcmp(stored_secret, cs_hash_hex, (uint32_t)strlen(cs_hash_hex)))
					valid_client = 1;
			}
		}
		sqlite3_finalize(stmt);
	}

	/*
	 * Look up the code before deciding client validity: a client may
	 * authenticate either with a client_secret (confidential client) OR, per
	 * RFC 7636, with PKCE -- a code_verifier that matches the code_challenge
	 * stored when /api/authorize issued the code.  PKCE is specifically how
	 * public clients (eg a web app server acting as OAuth client, which cannot
	 * hold a secret) authenticate at the token endpoint, so we must not reject
	 * a PKCE flow merely because no client_secret was sent.  The PKCE proof
	 * itself is verified below; here we only establish that one of the two
	 * authentication factors is available, and that the code is valid.
	 */
	uint32_t uid = 0;
	uint64_t auth_time = 0;
	char stored_challenge[128] = {0};
	char stored_method[16] = {0};

	if (sqlite3_prepare_v2(vhd->db, "SELECT uid, code_challenge, code_challenge_method, auth_time, expires FROM oauth_codes WHERE code = ? AND client_id = ? AND redirect_uri = ? AND expires > ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, code, -1, SQLITE_TRANSIENT);
		sqlite3_bind_text(stmt, 2, client_id, -1, SQLITE_TRANSIENT);
		sqlite3_bind_text(stmt, 3, redirect_uri, -1, SQLITE_TRANSIENT);
		sqlite3_bind_int64(stmt, 4, (sqlite_int64)time(NULL));
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			uid = (uint32_t)sqlite3_column_int(stmt, 0);
			lws_strncpy(stored_challenge, (const char *)sqlite3_column_text(stmt, 1), sizeof(stored_challenge));
			lws_strncpy(stored_method, (const char *)sqlite3_column_text(stmt, 2), sizeof(stored_method));
			auth_time = (uint64_t)sqlite3_column_int64(stmt, 3);
			/*
			 * a code from before auth_time was stored was issued
			 * for a session that logged in no later than the code
			 * itself, AUTH_CODE_VALIDITY_SECS before it expires
			 */
			if (!auth_time)
				auth_time = (uint64_t)sqlite3_column_int64(
					stmt, 4) - AUTH_CODE_VALIDITY_SECS;
		}
		sqlite3_finalize(stmt);
	}

	/*
	 * The code carries on the session it was issued for: it can't mint
	 * for one that has reached max-session-secs since its login
	 */
	if (uid && !auth_session_life(vhd, auth_time, vhd->jwt_validity_secs)) {
		lwsl_wsi_notice(wsi, "%s: code for uid %u of a session past "
				"max-session-secs refused", __func__, uid);
		uid = 0;
	}

	if (!uid) {
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_grant\"}");
		goto send;
	}

	/*
	 * Client is authenticated if a secret matched, or if the code was issued
	 * with a PKCE challenge (the challenge is verified below).  Reject only
	 * when neither factor is present.
	 */
	if (!valid_client && !stored_challenge[0]) {
		pss->http_response_code = HTTP_STATUS_UNAUTHORIZED;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_client\"}");
		goto send;
	}

	if (sqlite3_prepare_v2(vhd->db, "DELETE FROM oauth_codes WHERE code = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, code, -1, SQLITE_TRANSIENT);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}

	if (stored_challenge[0]) {
		if (!code_verifier || !code_verifier[0]) {
			pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_request\",\"error_description\":\"Missing code_verifier\"}");
			goto send;
		}

		if (!strcmp(stored_method, "S256")) {
			struct lws_genhash_ctx ctx;
			uint8_t hash[32];
			char b64[64];

			if (lws_genhash_init(&ctx, LWS_GENHASH_TYPE_SHA256) ||
			    lws_genhash_update(&ctx, code_verifier, strlen(code_verifier)) ||
			    lws_genhash_destroy(&ctx, hash)) {
				pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
				len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"server_error\"}");
				goto send;
			}

			int n = lws_b64_encode_string((const char *)hash, 32, b64, sizeof(b64));
			if (n > 0) {
				char *q = b64;
				while (*q) {
					if (*q == '+') *q = '-';
					if (*q == '/') *q = '_';
					if (*q == '=') { *q = '\0'; break; }
					q++;
				}
			}
			/*
			 * RFC 7636: code_challenge is base64url, which has no
			 * '=' padding.  Some client encoders (lws's own
			 * lws_b64_encode_string_url, used by lws-oauth2-client)
			 * emit '=' padding anyway; strip it from the stored
			 * challenge before the comparison so a correctly-computed
			 * challenge is not rejected as a "PKCE mismatch" purely on
			 * padding differences.
			 */
			{
				char stored_nopad[128];
				const char *sp = stored_challenge;
				size_t sm = 0;
				while (*sp && *sp != '=' &&
				       sm < sizeof(stored_nopad) - 1)
					stored_nopad[sm++] = *sp++;
				stored_nopad[sm] = '\0';

				if (strlen(b64) != sm ||
				    lws_timingsafe_bcmp(b64, stored_nopad,
							(uint32_t)sm)) {
					pss->http_response_code =
							HTTP_STATUS_BAD_REQUEST;
					len = lws_snprintf(pl + LWS_PRE,
						sizeof(pl) - LWS_PRE,
						"{\"error\":\"invalid_grant\","
						"\"error_description\":"
						"\"PKCE mismatch\"}");
					goto send;
				}
			}
		} else {
			if (strlen(code_verifier) != strlen(stored_challenge) || lws_timingsafe_bcmp(code_verifier, stored_challenge, (uint32_t)strlen(code_verifier))) {
				pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
				len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE mismatch\"}");
				goto send;
			}
		}
	}

	char username[128] = {0};
	if (sqlite3_prepare_v2(vhd->db, "SELECT username FROM users WHERE uid = ?", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_int(stmt, 1, (int)uid);
		if (sqlite3_step(stmt) == SQLITE_ROW)
			lws_strncpy(username, (const char *)sqlite3_column_text(stmt, 0), sizeof(username));
		sqlite3_finalize(stmt);
	}

	size_t jwt_len = sizeof(jwt);
	if (!lws_auth_generate_token(vhd, username, uid, auth_time,
				     pss->client_addr, jwt, &jwt_len)) {
		/*
		 * If long-term refresh sessions are enabled, mint one for this
		 * user and include it in the response so the OAuth client (the
		 * app server) can set auth_refresh_session on the app host --
		 * the browser never talks to us directly here, so we cannot set
		 * that cookie ourselves in the delegate flow.  Without this,
		 * silent renewal (background + cold-load) has nothing to renew.
		 */
		char refresh_code[65];

		pss->http_response_code = HTTP_STATUS_OK;
		if (vhd->refresh_token_validity_secs > 0 &&
		    lws_auth_mint_refresh(vhd, uid, auth_time, refresh_code,
					  NULL))
			len = lws_snprintf(pl + LWS_PRE,
				sizeof(pl) - LWS_PRE,
				"{\"access_token\":\"%s\",\"token_type\":\"Bearer\","
				"\"expires_in\":%llu,\"refresh_token\":\"%s\","
				"\"refresh_expires_in\":%llu}",
				jwt, (unsigned long long)auth_session_life(vhd,
					auth_time, vhd->jwt_validity_secs),
				refresh_code,
				(unsigned long long)auth_session_life(vhd,
					auth_time,
					vhd->refresh_token_validity_secs));
		else
			len = lws_snprintf(pl + LWS_PRE,
				sizeof(pl) - LWS_PRE,
				"{\"access_token\":\"%s\",\"token_type\":\"Bearer\","
				"\"expires_in\":%llu}",
				jwt, (unsigned long long)auth_session_life(vhd,
					auth_time, vhd->jwt_validity_secs));
		goto send;
	}

	pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"server_error\"}");

send:
	/*
	 * Never log the body: on the success path it is the complete bearer
	 * credential -- the signed access token and the long-lived refresh
	 * token -- and LLL_INFO is compiled in by default, so debugging an
	 * OAuth integration used to persist live credentials to disk.  Same
	 * rule auth_check_csrf() already follows.  The status code is enough
	 * to tell the flows apart.
	 */
	lwsl_wsi_info(wsi, "%s: /api/token -> HTTP %u (%d byte body)",
			__func__, pss->http_response_code, len);
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

struct auth_registration {
	char email[129], pass[129], salt[33], totp[65];
};

/*
 * The registration verify_hash h names, if it has not expired.  Returns 0 and
 * fills r if there is one.
 */
static int
auth_registration_lookup(struct per_vhost_data__auth_server *vhd,
			 const char *h, struct auth_registration *r)
{
	sqlite3_stmt *stmt;
	int ret = 1;

	/* the hash is the one-time registration credential: never log it */

	if (sqlite3_prepare_v2(vhd->db, "SELECT email, password_hash, salt, "
			       "totp_secret FROM registrations WHERE "
			       "verify_hash = ? AND expires >= ?", -1, &stmt,
			       NULL) != SQLITE_OK) {
		lwsl_err("verify: db prepare failed: %s\n",
			 sqlite3_errmsg(vhd->db));

		return 1;
	}

	sqlite3_bind_text(stmt, 1, h, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(stmt, 2, (sqlite_int64)time(NULL));

	if (sqlite3_step(stmt) == SQLITE_ROW) {
		lws_strncpy(r->email, (const char *)sqlite3_column_text(stmt, 0),
			    sizeof(r->email));
		lws_strncpy(r->pass, (const char *)sqlite3_column_text(stmt, 1),
			    sizeof(r->pass));
		lws_strncpy(r->salt, (const char *)sqlite3_column_text(stmt, 2),
			    sizeof(r->salt));
		lws_strncpy(r->totp, (const char *)sqlite3_column_text(stmt, 3),
			    sizeof(r->totp));
		ret = 0;
	} else
		lwsl_info("verify: no live registration for the hash\n");

	sqlite3_finalize(stmt);

	return ret;
}

static int
auth_is_post(struct lws *wsi)
{
	char *uri;
	int ulen;

	return lws_http_get_uri_and_method(wsi, &uri, &ulen) == LWSHUMETH_POST;
}

/*
 * POST /api/verify, from the page the mailed link shows: the registration
 * becomes the account, and the TOTP seed and backup codes are shown, once.
 */
static int
lws_auth_api_verify(struct lws *wsi, struct per_vhost_data__auth_server *vhd,
		    struct per_session_data__auth_server *pss)
{
	const char *h = lws_spa_get_string(pss->spa, EP_VERIFY_HASH);
	struct auth_registration r;
	sqlite3_stmt *stmt;
	char hbuf[64], uri[256];
	int ins_ok;

	if (auth_check_csrf(wsi, vhd, pss)) {
		lws_return_http_status(wsi, HTTP_STATUS_FORBIDDEN, "Forbidden");

		return lws_http_transaction_completed(wsi);
	}

	if (!h || !h[0] || strlen(h) >= sizeof(hbuf)) {
		lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Missing Hash");

		return lws_http_transaction_completed(wsi);
	}
	lws_strncpy(hbuf, h, sizeof(hbuf));

	if (auth_registration_lookup(vhd, hbuf, &r)) {
		auth_record_strike(vhd, wsi, pss->client_addr);

		lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Invalid or Expired Link");

		return lws_http_transaction_completed(wsi);
	}

	/*
	 * The registration is a one-time credential: everything below is gated
	 * on the users INSERT succeeding.  A replay fails UNIQUE(username) and
	 * gets the same answer as an invalid link, so the TOTP seed is shown,
	 * and one set of ten backup codes is minted, exactly once.  It also
	 * makes the users_count == 1 "first user gets the '*' grant" decision
	 * below sound.
	 */
	ins_ok = 0;
	if (sqlite3_prepare_v2(vhd->db, "INSERT INTO users (username, password_hash, salt, totp_secret) VALUES (?, ?, ?, ?)", -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, r.email, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 2, r.pass, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 3, r.salt, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 4, r.totp, -1, SQLITE_STATIC);
		if (sqlite3_step(stmt) == SQLITE_DONE)
			ins_ok = 1;
		sqlite3_finalize(stmt);
	}

	if (!ins_ok) {
		lwsl_notice("verify: registration already "
			    "consumed or user exists\n");
		auth_record_strike(vhd, wsi, pss->client_addr);
		lws_return_http_status(wsi,
			HTTP_STATUS_BAD_REQUEST,
			"Invalid or Expired Link");

		return lws_http_transaction_completed(wsi);
	}

	int users_count = 0;
	if (sqlite3_prepare_v2(vhd->db, "SELECT COUNT(*) FROM users", -1, &stmt, NULL) == SQLITE_OK) {
		if (sqlite3_step(stmt) == SQLITE_ROW) users_count = sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);
	}

	char backup_codes_html[2048] = "";
	char *b_p = backup_codes_html;
	char *b_end = backup_codes_html + sizeof(backup_codes_html);

	for (int i = 0; i < 10; i++) {
		uint8_t rand_bytes[4];
		lws_get_random(vhd->context, rand_bytes, sizeof(rand_bytes));
		uint32_t raw_code = (uint32_t)rand_bytes[0] | ((uint32_t)rand_bytes[1] << 8) | ((uint32_t)rand_bytes[2] << 16) | ((uint32_t)rand_bytes[3] << 24);
		uint32_t bcode = raw_code % 1000000;

		if (sqlite3_prepare_v2(vhd->db, "INSERT INTO backup_codes (uid, code) VALUES ((SELECT uid FROM users WHERE username=?), ?)", -1, &stmt, NULL) == SQLITE_OK) {
			char bcode_str[16];
			lws_snprintf(bcode_str, sizeof(bcode_str), "%06u", bcode);
			sqlite3_bind_text(stmt, 1, r.email, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 2, bcode_str, -1, SQLITE_STATIC);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);

			b_p += lws_snprintf(b_p, lws_ptr_diff_size_t(b_end, b_p), "<span class=\"backup-code\">%06u</span>", bcode);
		}
	}

	/* Always add public grant to newly minted users */
	sqlite3_exec(vhd->db, "INSERT OR IGNORE INTO services (name) VALUES ('public')", NULL, NULL, NULL);
	sqlite3_stmt *gstmt = NULL;
	if (sqlite3_prepare_v2(vhd->db, "INSERT INTO grants (uid, service_id, grant_level) VALUES ((SELECT uid FROM users WHERE username=?), (SELECT service_id FROM services WHERE name='public'), 1)", -1, &gstmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(gstmt, 1, r.email, -1, SQLITE_TRANSIENT);
		sqlite3_step(gstmt);
		sqlite3_finalize(gstmt);
	}

	if (users_count == 1) {
		/*
		 * First user gets the TOFU "god" wildcard grant
		 * over the '*' service.  Insert the '*' service by
		 * name only and let sqlite pick its service_id:
		 * hardcoding service_id=1 collides with the
		 * 'public' service created above (which also
		 * autoincrements to 1), and INSERT OR IGNORE then
		 * silently drops the '*' row, leaving the TOFU
		 * user without superpowers.  Grant on whatever id
		 * '*' actually got, the same way every other code
		 * path looks up '*' by name.
		 */
		sqlite3_exec(vhd->db, "INSERT OR IGNORE INTO services (name) VALUES ('*')", NULL, NULL, NULL);
		gstmt = NULL;
		if (sqlite3_prepare_v2(vhd->db, "INSERT INTO grants (uid, service_id, grant_level) VALUES ((SELECT uid FROM users WHERE username=?), (SELECT service_id FROM services WHERE name='*'), 2)", -1, &gstmt, NULL) == SQLITE_OK) {
			sqlite3_bind_text(gstmt, 1, r.email, -1, SQLITE_TRANSIENT);
			sqlite3_step(gstmt);
			sqlite3_finalize(gstmt);
		}
	}

	lws_snprintf(uri, sizeof(uri), "otpauth://totp/%s:%s?secret=%s&issuer=%s",
		vhd->auth_domain, r.email, r.totp, vhd->auth_domain);

	size_t alloc_size = 32768 + LWS_PRE;  /* Plenty for verify HTML */
	uint8_t *buf = malloc(alloc_size);
	if (!buf) {
		lwsl_info("verify OOM for HTML buffer\n");
		lws_return_http_status(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR, "OOM");
		return lws_http_transaction_completed(wsi);
	}

	uint8_t *body_start = buf + LWS_PRE;
	uint8_t *body_end = buf + alloc_size - LWS_PRE - 1;
	uint8_t *p = body_start;

	p += lws_snprintf((char *)p, lws_ptr_diff_size_t(body_end, p),
		"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Account Confirmed</title>"
		"<link rel=\"stylesheet\" href=\"../auth.css\">"
		"%s%s%s"
		"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
		"</head>"
		"<body><div class=\"background-elements\"><div class=\"orb orb-1\"></div><div class=\"orb orb-2\"></div><div class=\"orb orb-3\"></div></div>"
		"<div class=\"auth-container\"><div class=\"glass-panel totp-setup-box\"><div class=\"panel-header\"><h1>Account Confirmed</h1>"
		"<p>Scan this into your Authenticator app within 5 minutes!</p>"
		"<div class=\"qr-container\">"
		"<p class=\"qr-hint\">(Or tap the QR code on mobile devices)</p></div>"
		"</div>"
		"<div class=\"qrcode-container\"><a href=\"%s\" title=\"Tap to open Authenticator App\">"
		"<img src=\"totp_svg?h=%s\" width=\"200\" height=\"200\" alt=\"TOTP Setup QR\"></a></div>"
		"<p class=\"totp-secret-text\">%s</p>"
		"<hr class=\"auth-divider\">"
		"<h3>Emergency Backup Codes</h3>"
		"<p class=\"warning-text\">Save these codes in a secure place. This is the <b>ONLY</b> time they will be shown.</p>"
		"<div class=\"backup-codes-container\">%s</div>"
		"<div class=\"panel-footer\"><a href=\"../\" class=\"btn-link\">Proceed to Login</a></div>"
		"</div></div></body></html>",
		vhd->ui_css[0] ? "<link rel=\"stylesheet\" href=\"" : "",
		vhd->ui_css[0] ? vhd->ui_css : "",
		vhd->ui_css[0] ? "\">" : "",
		uri, hbuf, r.totp, backup_codes_html);

	size_t body_len = lws_ptr_diff_size_t(p, body_start);
	if (lws_buflist_append_segment(&pss->tx_buflist, buf, body_len + LWS_PRE) < 0) {
		free(buf);
		return -1;
	}
	free(buf);

	return send_auth_headers(wsi, pss, "text/html", NULL, NULL);
}

static int
lws_auth_api_register(struct lws *wsi, struct per_vhost_data__auth_server *vhd,

		      struct per_session_data__auth_server *pss)
{
	const char *peer = pss->client_addr;
	char pl[1024 + LWS_PRE], auto_salt[64] = {0}, hex[129] = {0}, totp_b32[64] = {0}, verify_hash[64] = {0};
        uint8_t salt_raw[16], hash[64], totp_bytes[10], vhash_raw[16];
        sqlite3_stmt *stmt_chk, *stmt;
        int len, users_empty = 0;
        const char *user, *pass;

        if (sqlite3_prepare_v2(vhd->db, "SELECT COUNT(*) FROM users", -1,
                                   &stmt_chk, NULL) == SQLITE_OK) {
            if (sqlite3_step(stmt_chk) == SQLITE_ROW &&
                sqlite3_column_int(stmt_chk, 0) == 0) {
                users_empty = 1;
            }
            sqlite3_finalize(stmt_chk);
        }

	if (users_empty) {
		/* Allow initial TOFU admin bootstrap globally across interfaces without IP restriction */
	} else {
		/* Not empty: enforce public registration policy */
		if (!vhd->registration_ui) {
			lwsl_info("reg denied (ui disabled)\n");
			pss->http_response_code = HTTP_STATUS_FORBIDDEN;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Registration Disabled\"}");
			goto send;
		}
	}

	if (auth_check_csrf(wsi, vhd, pss)) {
		pss->http_response_code = HTTP_STATUS_FORBIDDEN;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"CSRF validation failed\"}");
		goto send;
	}

	user = lws_spa_get_string(pss->spa, EP_USER);
	pass = lws_spa_get_string(pss->spa, EP_PASS);

	lwsl_user("%s: Registration requested for user: '%s'\n", __func__, user ? user : "NULL");

	if (!user || !pass) {
		lwsl_err("%s: Missing credentials in POST\n", __func__);
		lwsl_info("reg missing credentials POST\n");
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Missing Credentials\"}");
		goto send;
	}

	/*
	 * The reset flow enforces a minimum of 8 (see
	 * lws_auth_api_reset_password()) but registration checked only that a
	 * password field was *present*, so an account -- including the TOFU
	 * administrator created during bootstrap -- could be created with a
	 * one-character or empty password.  Same policy on both paths.
	 */
	if (strlen(pass) < 8) {
		lwsl_info("reg password too short\n");
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Password too short (min 8 chars)\"}");
		goto send;
	}

	int user_len = (int)strlen(user);
	if (user_len < 3 || user_len > 64) {
		lwsl_info("reg invalid username length\n");
		pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid Username length\"}");
		goto send;
	}

	for (int i = 0; i < user_len; i++) {
		char c = user[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '@' || c == '.' ||
		      c == '-' || c == '_' || c == '+')) {
			lwsl_info("reg invalid charset\n");
			pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
			len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Invalid Username characters\"}");
			goto send;
		}
	}

	char query_clean[128];
	lws_snprintf(query_clean, sizeof(query_clean), "DELETE FROM registrations WHERE expires < %llu", (unsigned long long)time(NULL));
	sqlite3_exec(vhd->db, query_clean, NULL, NULL, NULL);

	int exists = 0;
	if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM users WHERE username = ?", -1, &stmt_chk, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt_chk, 1, user, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(stmt_chk) == SQLITE_ROW) exists = 1;
		sqlite3_finalize(stmt_chk);
	}

	/*
	 * A registered address, and one with a verification pending, get the
	 * same answer as a free one: an address-specific refusal told anyone
	 * which addresses have accounts here.  The attempt still costs a
	 * strike, so the probing rate is bounded like a wrong password's.
	 */
	if (exists) {
		lwsl_info("reg: email already fully registered, answering as "
			  "if sent\n");
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_OK;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"status\":\"If the address is free, a verification email has been sent\"}");
		goto send;
	}

	if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM registrations WHERE email = ?", -1, &stmt_chk, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt_chk, 1, user, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(stmt_chk) == SQLITE_ROW) exists = 1;
		sqlite3_finalize(stmt_chk);
	}

	if (exists) {
		lwsl_info("reg: pending verification already circulating, "
			  "answering as if sent\n");
		auth_record_strike(vhd, wsi, peer);
		pss->http_response_code = HTTP_STATUS_OK;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"status\":\"If the address is free, a verification email has been sent\"}");
		goto send;
	}

	auth_record_strike(vhd, wsi, peer); /* Throttle IP naturally to maximally 4 gen / 120s universally */

	if (auth_kdf_budget_take(vhd)) {
		lwsl_wsi_notice(wsi, "%s: KDF budget exhausted", __func__);
		pss->http_response_code = HTTP_STATUS_SERVICE_UNAVAILABLE;
		len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Too many attempts, try again shortly\"}");
		goto send;
	}

	const char *query = "INSERT OR REPLACE INTO registrations (email, password_hash, salt, totp_secret, verify_hash, expires) VALUES (?, ?, ?, ?, ?, ?)";

	lws_get_random(vhd->context, salt_raw, sizeof(salt_raw));
	lws_b32_encode_string((const char *)salt_raw, sizeof(salt_raw), auto_salt, sizeof(auto_salt));
	lws_get_random(vhd->context, totp_bytes, sizeof(totp_bytes));
	lws_b32_encode_string((const char *)totp_bytes, sizeof(totp_bytes), totp_b32, sizeof(totp_b32));
	lws_get_random(vhd->context, vhash_raw, sizeof(vhash_raw));
	lws_hex_from_byte_array(vhash_raw, sizeof(vhash_raw), verify_hash, sizeof(verify_hash));

	uint64_t expires = (uint64_t)time(NULL) + 600;

	if (!pbkdf2_sha512((const char *)pass, (const char *)auto_salt, 100000, hash)) {
		lws_genhash_render(LWS_GENHASH_TYPE_SHA512, hash, hex, sizeof(hex));

		if (sqlite3_prepare_v2(vhd->db, query, -1, &stmt, NULL) != SQLITE_OK)
                        goto fail;

                sqlite3_bind_text(stmt, 1, user, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 2, hex, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 3, auto_salt, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 4, totp_b32, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 5, verify_hash, -1, SQLITE_STATIC);
                sqlite3_bind_int64(stmt, 6, (sqlite_int64)expires);
                int sr = sqlite3_step(stmt);
                sqlite3_finalize(stmt);

                if (sr != SQLITE_DONE) {
                        lwsl_err("DB insert failed: %s\n", sqlite3_errmsg(vhd->db));
                        auth_record_strike(vhd, wsi, peer);
                        pss->http_response_code = HTTP_STATUS_BAD_REQUEST;
                        len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"User creation failed\"}");
                        goto send;
                }

                if (vhd->smtp) {
                        char url[512], mbody[1024];

                        lws_snprintf(url, sizeof(url), "https://%s/api/verify?h=%s",
                                        lws_get_vhost_name(vhd->vhost), verify_hash);
                        lws_snprintf(mbody, sizeof(mbody), vhd->email_body, url);

                        lws_smtp_email_t payload;
                        memset(&payload, 0, sizeof(payload));
                        payload.from = vhd->email_from;
                        payload.to = user;
                        payload.subject = vhd->email_subject;
                        payload.body = mbody;

                        if (lws_smtpc_queue(vhd->smtp, &payload, NULL, NULL)) {
                                lwsl_err("Failed to queue verification email\n");
                                pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
                                len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Email Delivery Failed\"}");

                                goto send;
                        }
                }

                pss->http_response_code = HTTP_STATUS_OK;
                len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"status\":\"Verification dispatched\"}");
                lwsl_info("reg successful, dispatched verification.\n");

                goto send;

	}
fail:
	lwsl_info("reg hash generation or DB query failed\n");
	auth_record_strike(vhd, wsi, peer);
	pss->http_response_code = HTTP_STATUS_INTERNAL_SERVER_ERROR;
	len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE, "{\"error\":\"Internal Error\"}");

send:
	if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
		return -1;

	return send_auth_headers(wsi, pss, "application/json", NULL, NULL);
}

/*
 * Releases what the vhd holds.  PROTOCOL_DESTROY uses it, and so does a
 * PROTOCOL_INIT that fails part way: the library frees a failed protocol's
 * vhd itself and never sends it PROTOCOL_DESTROY, so what init already
 * opened (db, key) has to be released before returning the failure.
 */

static void
auth_feed_snap_unref(struct auth_feed_snap **ps);
static void
auth_feed_check(lws_sorted_usec_list_t *sul);

static void
auth_server_vhd_release(struct per_vhost_data__auth_server *vhd)
{
	lws_sul_cancel(&vhd->sul_feed);
	lws_sul_cancel(&vhd->sul_sweep);
	auth_feed_snap_unref(&vhd->feed_snap);
	lws_explicit_bzero(vhd->feed_secret, sizeof(vhd->feed_secret));

	if (vhd->db) {
		sqlite3_close(vhd->db);
		vhd->db = NULL;
	}
	lws_jwk_destroy(&vhd->jwk);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->ip_strikes)) {
		auth_server_strike_t *s = lws_container_of(d,
						auth_server_strike_t, list);

		lws_dll2_remove(&s->list);
		free(s);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->user_strikes)) {
		auth_server_strike_t *s = lws_container_of(d,
						auth_server_strike_t, list);

		lws_dll2_remove(&s->list);
		free(s);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->nouser_strikes)) {
		auth_server_strike_t *s = lws_container_of(d,
						auth_server_strike_t, list);

		lws_dll2_remove(&s->list);
		free(s);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->ip_bans)) {
		auth_server_ban_t *b = lws_container_of(d, auth_server_ban_t,
							list);

		lws_dll2_remove(&b->list);
		free(b);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->pending_2fa)) {
		auth_server_2fa_pending_t *p = lws_container_of(d,
					auth_server_2fa_pending_t, list);

		lws_dll2_remove(&p->list);
		free(p);
	} lws_end_foreach_dll_safe(d, d1);
}

static int
callback_auth_server(struct lws *wsi, enum lws_callback_reasons reason,
		     void *user, void *in, size_t len)
{
	struct per_session_data__auth_server *pss =
			(struct per_session_data__auth_server *)user;
	struct per_vhost_data__auth_server *vhd =
			(struct per_vhost_data__auth_server *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi),
					lws_get_protocol(wsi));
	const struct lws_protocol_vhost_options *pvo;

        switch (reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		if (!in)
			return 0;

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi),
				sizeof(struct per_vhost_data__auth_server));
		if (!vhd)
			return 1;

		vhd->context = lws_get_context(wsi);
		vhd->protocol = lws_get_protocol(wsi);
		vhd->vhost = lws_get_vhost(wsi);

	        /* defaults */
		lws_strncpy(vhd->db_path, "/var/db/lws-auth.sqlite3", sizeof(vhd->db_path));
		lws_strncpy(vhd->auth_domain, "auth.warmcat.com", sizeof(vhd->auth_domain));
		vhd->cookie_domain[0] = '\0';
		lws_strncpy(vhd->jwk_path, "/var/db/lws-auth.jwk", sizeof(vhd->jwk_path));
		lws_strncpy(vhd->jwt_alg, "ES256", sizeof(vhd->jwt_alg));
		lws_strncpy(vhd->cookie_name, "auth_session", sizeof(vhd->cookie_name));
		lws_strncpy(vhd->ui_title, "Secure Gateway", sizeof(vhd->ui_title));
		lws_strncpy(vhd->ui_subtitle, "Authenticate your session to continue", sizeof(vhd->ui_subtitle));
		lws_strncpy(vhd->ui_new_network, "New to the network?", sizeof(vhd->ui_new_network));
		vhd->ui_css[0] = '\0';
		vhd->jwt_validity_secs = 86400; // 24 hours
		vhd->registration_ui = 0;
		vhd->auth_log_limit = 10;
		vhd->kdf_per_sec = 8;

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "db_path");
		if (pvo)
			lws_strncpy(vhd->db_path, pvo->value, sizeof(vhd->db_path));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "auth-domain");
		if (pvo)
			lws_strncpy(vhd->auth_domain, pvo->value, sizeof(vhd->auth_domain));

		vhd->cookie_domain[0] = '\0';
		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "cookie-domain");
		if (pvo)
			lws_strncpy(vhd->cookie_domain, pvo->value, sizeof(vhd->cookie_domain));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "jwk_path");
		if (pvo)
			lws_strncpy(vhd->jwk_path, pvo->value, sizeof(vhd->jwk_path));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "registration_ui");
		if (pvo)
			vhd->registration_ui = !strcmp(pvo->value, "1") || !strcmp(pvo->value, "true");

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "email-from");
		if (pvo)
			lws_strncpy(vhd->email_from, pvo->value, sizeof(vhd->email_from));
		else
			lws_strncpy(vhd->email_from, "noreply@warmcat.com", sizeof(vhd->email_from));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "email-subject");
		if (pvo)
			lws_strncpy(vhd->email_subject, pvo->value, sizeof(vhd->email_subject));
		else
			lws_strncpy(vhd->email_subject, "Complete your registration", sizeof(vhd->email_subject));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "email-body");
		if (pvo)
			lws_strncpy(vhd->email_body, pvo->value, sizeof(vhd->email_body));
		else
			lws_strncpy(vhd->email_body, "Please visit the following link to confirm your account securely:\r\n%s", sizeof(vhd->email_body));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "jwt_alg");
		if (pvo)
			lws_strncpy(vhd->jwt_alg, pvo->value, sizeof(vhd->jwt_alg));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "cookie-name");
		if (pvo)
			lws_strncpy(vhd->cookie_name, pvo->value, sizeof(vhd->cookie_name));

		pvo = lws_pvo_search((const struct lws_protocol_vhost_options *)in, "trusted-proxies");
		if (pvo && pvo->value)
			lws_strncpy(vhd->trusted_proxies, pvo->value, sizeof(vhd->trusted_proxies));

		pvo = lws_pvo_search((const struct lws_protocol_vhost_options *)in, "feed-secret");
		if (pvo && pvo->value &&
		    lws_auth_feed_secret_load(pvo->value, vhd->feed_secret,
					      sizeof(vhd->feed_secret))) {
			lwsl_vhost_err(vhd->vhost, "feed-secret must be %d to "
				       "%d printable characters, or a file "
				       "holding them: the auth feed is "
				       "disabled", LWS_AUTH_FEED_SECRET_MIN,
				       LWS_AUTH_FEED_SECRET_MAX);
			vhd->feed_secret[0] = '\0';
		}

		pvo = lws_pvo_search((const struct lws_protocol_vhost_options *)in, "ui-title");
		if (pvo) lws_strncpy(vhd->ui_title, pvo->value, sizeof(vhd->ui_title));

		pvo = lws_pvo_search((const struct lws_protocol_vhost_options *)in, "ui-subtitle");
		if (pvo) lws_strncpy(vhd->ui_subtitle, pvo->value, sizeof(vhd->ui_subtitle));

		pvo = lws_pvo_search((const struct lws_protocol_vhost_options *)in, "ui-new-network");
		if (pvo) lws_strncpy(vhd->ui_new_network, pvo->value, sizeof(vhd->ui_new_network));

		pvo = lws_pvo_search((const struct lws_protocol_vhost_options *)in, "ui-css");
		if (pvo) lws_strncpy(vhd->ui_css, pvo->value, sizeof(vhd->ui_css));

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "jwt-validity-secs");
		if (pvo)
			vhd->jwt_validity_secs = (unsigned long long)atoll(pvo->value);

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "refresh-validity-secs");
		if (pvo)
			vhd->refresh_token_validity_secs = (unsigned long long)atoll(pvo->value);
		else
			vhd->refresh_token_validity_secs = 0;

		/* see auth_session_end() */
		vhd->max_session_secs = 30ull * 24 * 3600;
		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "max-session-secs");
		if (pvo)
			vhd->max_session_secs = (unsigned long long)atoll(pvo->value);

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "auth-log-limit");
		if (pvo)
			vhd->auth_log_limit = (unsigned int)atoi(pvo->value);

		pvo = lws_pvo_search(
			(const struct lws_protocol_vhost_options *)in, "kdf-per-sec");
		if (pvo && pvo->value) {
			int k = atoi(pvo->value);

			/* at least one, and few enough to keep the sums sane */
			vhd->kdf_per_sec = (unsigned int)(k < 1 ? 1 :
							  (k > 1000 ? 1000 : k));
		}

		lwsl_notice("Auth Server plugin initialized: domain '%s', db '%s', jwk '%s', alg '%s', reg_ui %d\n",
			 vhd->auth_domain, vhd->db_path, vhd->jwk_path, vhd->jwt_alg, vhd->registration_ui);

		/* load or generate JWK */
		if (lws_jwk_load(&vhd->jwk, vhd->jwk_path, NULL, NULL)) {
			lwsl_notice("Generating new EC JWK at %s\n", vhd->jwk_path);
			if (lws_jwk_generate(vhd->context, &vhd->jwk,
			                     LWS_GENCRYPTO_KTY_EC, 256, "P-256") ||
			    lws_jwk_save(&vhd->jwk, vhd->jwk_path)) {
				lwsl_vhost_err(vhd->vhost, "Auth plugin failed to generate or save JWK\n");
				auth_server_vhd_release(vhd);
				return -1;
			}
		}

		/*
		 * Export public key strictly for downstream distribution.
		 *
		 * A symmetric (HS*) key has no public part, it is the signing
		 * secret itself, so it is never published: validators must be
		 * given it out of band, and the JWKS stays an empty key set
		 */
		lws_strncpy(vhd->jwks_json, "{\"keys\":[]}",
			    sizeof(vhd->jwks_json));
		{
			char pub_path[300];

			lws_snprintf(pub_path, sizeof(pub_path), "%s.pub",
				     vhd->jwk_path);

			if (vhd->jwk.kty == LWS_GENCRYPTO_KTY_OCT) {
				struct lws_jwk stale;

				lwsl_vhost_notice(vhd->vhost, "symmetric jwk: "
						  "not published in the JWKS");

				/*
				 * Before C-633, an oct key's export here
				 * included its secret k, and it was written to
				 * the .pub "for downstream distribution" and
				 * served as the JWKS.  Nothing written now
				 * replaces that file, so say what it means if
				 * one is still there holding a symmetric key
				 */
				memset(&stale, 0, sizeof(stale));
				if (!lws_jwk_load(&stale, pub_path, NULL, NULL) &&
				    stale.kty == LWS_GENCRYPTO_KTY_OCT)
					lwsl_vhost_warn(vhd->vhost, "%s holds a "
						"symmetric key, as written by "
						"versions that published the "
						"HS* signing secret: treat the "
						"key at %s as disclosed, "
						"replace it and delete %s",
						pub_path, vhd->jwk_path,
						pub_path);
				lws_jwk_destroy(&stale);
			} else {
				char pub[LWS_SSO_MAX_COOKIE];
				int plen = sizeof(pub);

				if (lws_jwk_export(&vhd->jwk, 0, pub, &plen) > 0) {
					/* for downstream distribution */
					if (lws_plat_write_file(pub_path, pub,
								strlen(pub)))
						lwsl_vhost_warn(vhd->vhost,
							"unable to write %s",
							pub_path);

					/* Cache the JWKS JSON response natively */
					lws_snprintf(vhd->jwks_json,
						     sizeof(vhd->jwks_json),
						     "{\"keys\":[%s]}", pub);
				}
			}
		}

		/* Initialize sqlite database using lws_struct */
		if (lws_struct_sq3_open(vhd->context, vhd->db_path, 1, &vhd->db)) {
			lwsl_err("%s: could not open local database at %s. FATAL.\n", __func__, vhd->db_path);
			auth_server_vhd_release(vhd);
			return -1;
		}

		if (sqlite3_exec(vhd->db, schema_init, NULL, NULL, NULL) != SQLITE_OK) {
			lwsl_vhost_err(vhd->vhost, "Auth plugin schema creation failed: %s\n",
				 sqlite3_errmsg(vhd->db));
			auth_server_vhd_release(vhd);
			return -1;
		}

		/* attempt to add session_epoch / totp_last if upgrading from an
		 * older schema (harmless failure when they already exist) */
		sqlite3_exec(vhd->db, "ALTER TABLE users ADD COLUMN session_epoch INTEGER DEFAULT 0;", NULL, NULL, NULL);
		sqlite3_exec(vhd->db, "ALTER TABLE users ADD COLUMN totp_last INTEGER DEFAULT 0;", NULL, NULL, NULL);
		/* ... and the session's login time, see auth_session_end() */
		sqlite3_exec(vhd->db, "ALTER TABLE oauth_codes ADD COLUMN auth_time INTEGER DEFAULT 0;", NULL, NULL, NULL);
		sqlite3_exec(vhd->db, "ALTER TABLE auth_sessions ADD COLUMN auth_time INTEGER DEFAULT 0;", NULL, NULL, NULL);
		/* ... and who asked for a device code, see device_auth */
		sqlite3_exec(vhd->db, "ALTER TABLE device_codes ADD COLUMN host VARCHAR;", NULL, NULL, NULL);

#if !defined(WIN32)
		{
			uid_t uid = (uid_t)-1;
			gid_t gid = (gid_t)-1;

			lws_get_effective_uid_gid(vhd->context, &uid, &gid);
			if (uid != (uid_t)-1 || gid != (gid_t)-1) {
				char parent[256];
				char *last_slash;

				lws_strncpy(parent, vhd->db_path, sizeof(parent));

				if (chown(parent, uid, gid))
					lwsl_warn("Auth plugin could not chown database file '%s'\n", parent);
				else
					lwsl_notice("Auth plugin chowned database file '%s' to %d:%d\n", parent, (int)uid, (int)gid);

				last_slash = (char *)strrchr(parent, '/');
				if (last_slash && last_slash != parent) {
					*last_slash = '\0';
					if (chown(parent, uid, gid))
						lwsl_warn("Auth plugin could not chown database directory '%s'\n", parent);
					else
						lwsl_notice("Auth plugin chowned database directory '%s' to %d:%d\n", parent, (int)uid, (int)gid);
				}
			}
		}
#endif

		/* the bans that outlive a restart */
		auth_bans_load(vhd);

		/*
		 * Everything that expired while we were not running goes now,
		 * however much; from here the sweep is periodic and bounded
		 */
		auth_sweep_expired(vhd, -1);
		lws_sul_schedule(vhd->context, 0, &vhd->sul_sweep,
				 auth_sweep_cb,
				 AUTH_SWEEP_INTERVAL_SECS * LWS_US_PER_SEC);

		/*
		 * the vhost's smtp client, as its "lws-smtp-client" pvos say:
		 * a local relay on 127.0.0.1:25 if they say nothing
		 */
		vhd->smtp = lws_smtpc_vhost(vhd->vhost);
		if (!vhd->smtp)
			lwsl_vhost_err(vhd->vhost, "no smtp client: no mail "
				       "can be sent");

		/* the first snapshot is ready before anyone can subscribe */
		if (vhd->feed_secret[0])
			auth_feed_check(&vhd->sul_feed);

		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd)
			auth_server_vhd_release(vhd);
		break;

	case LWS_CALLBACK_HTTP:
		lwsl_info("HTTP: path='%s'\n", in ? (const char *)in : "NULL");

		/*
		 * No vhd means PROTOCOL_INIT did not set us up on this vhost:
		 * either the vhost gave no options for us (init returns
		 * without one) or init failed (unwritable key or db path,
		 * schema failure), in which case the library frees the vhd,
		 * warns and carries on.  The mount and the ws protocol stay
		 * reachable regardless, so every entry that needs the vhd
		 * refuses without it rather than dereferencing NULL.
		 */
		if (!vhd) {
			lwsl_wsi_warn(wsi, "auth server not initialized on "
					   "this vhost, 503");
			if (lws_return_http_status(wsi,
					HTTP_STATUS_SERVICE_UNAVAILABLE, NULL))
				return -1;

			return lws_http_transaction_completed(wsi);
		}
		/*
		 * Who the request is from, for the ban check here and for
		 * every strike, ban and audit row the request's later
		 * callbacks key on (G-111)
		 */
		if (auth_client_address(wsi, vhd, pss->client_addr,
					sizeof(pss->client_addr))) {
			if (lws_return_http_status(wsi,
					HTTP_STATUS_BAD_REQUEST, NULL))
				return -1;

			return lws_http_transaction_completed(wsi);
		}
		{
			const char *peer = pss->client_addr;
			uint64_t now = (uint64_t)time(NULL);
			char key[AUTH_HOST_KEY_LEN];

			/* Rapid ban-check, on the host's key */
			auth_host_key(peer, key, sizeof(key));
			auth_server_ban_t *b = auth_ban_find(vhd, key);
			int is_banned = 0;

			if (b && now > b->banned_until)
				/* it ran out */
				auth_ban_forget(vhd, b);
			else if (b && auth_peer_is_own(peer)) {
				/*
				 * A ban recorded before own-address strikes
				 * were exempted (or raced in from another
				 * vhost): our own address must never be
				 * blocked, forget it like one that ran out
				 * rather than enforce it.
				 */
				auth_ban_forget(vhd, b);
				lwsl_wsi_notice(wsi, "discarded stale ban on "
						"own address %s", peer);
			} else if (b)
				is_banned = 1;

			if (is_banned) {
				lwsl_wsi_notice(wsi, "Banned %s (%s) blocked",
						peer, key);
				return -1;
			}
		}


		if (in && (!strcmp((const char *)in, "/admin"))) {
			struct lws_jwt_auth *ja = auth_session_jwt(wsi, vhd);
			if (!ja || lws_jwt_auth_query_grant(ja, "*") < 1) {
				if (ja) lws_jwt_auth_destroy(&ja);
				lws_return_http_status(wsi, HTTP_STATUS_FORBIDDEN, "Forbidden");
				return lws_http_transaction_completed(wsi);
			}
			lws_jwt_auth_destroy(&ja);

			const char *html_fmt = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
				"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
				"<title>Auth Server Admin</title>"
				"<link rel=\"stylesheet\" href=\"../admin.css\">"
				"%s%s%s"
				"</head><body><div class=\"container\">"
				"<div class=\"panel-header\"><h1>Admin Console</h1></div>"
				"<div class=\"tabs\">"
				"<button id=\"tabUsers\" class=\"tab-active\">User Administration</button>"
				"<button id=\"tabClients\" class=\"tab-inactive\">Grants</button>"
				"</div>"
				"<div id=\"usersView\">"
				"<table id=\"usersTable\"><thead>"
				"<tr><th>UID</th><th>Username</th><th>Active Grants</th><th>Actions</th></tr>"
				"</thead><tbody></tbody></table>"
				"</div>"
				"<div id=\"clientsView\" class=\"hidden\">"
				"<button id=\"addClientBtn\" class=\"btn-success\">+ Add Grant</button>"
				"<table id=\"clientsTable\"><thead>"
				"<tr><th>Grant ID</th><th>Display Name</th><th>Allowed Redirect URIs</th><th>Actions</th></tr>"
				"</thead><tbody></tbody></table>"
				"</div>"
				"</div>"
				"<div id=\"modal\"><div class=\"modal-content\"><h3 id=\"modalTitle\">Edit Grants</h3>"
				"<p>Enter grants as comma-separated <code>service:level</code>.</p>"
				"<div class=\"form-group\"><input type=\"text\" id=\"grantsInput\" placeholder=\"service:level\"></div>"
				"<button id=\"saveBtn\">Save</button> <button id=\"cancelBtn\" class=\"btn-muted\">Cancel</button>"
				"</div></div>"
				"<div id=\"clientModal\" class=\"modal-backdrop\">"
				"<div class=\"modal-content\">"
				"<h3 id=\"cmTitle\">Manage Grant</h3>"
				"<div class=\"form-group\"><label class=\"form-label\">Grant ID</label><input type=\"text\" id=\"cmId\" class=\"form-input\"></div>"
				"<div class=\"form-group spaced\"><label class=\"form-label\">Display Name</label><input type=\"text\" id=\"cmName\" class=\"form-input\"></div>"
				"<div class=\"form-group spaced bottom\"><label class=\"form-label\">Redirect URIs (comma delim)</label><input type=\"text\" id=\"cmRedirects\" class=\"form-input\" placeholder=\"https://...\"></div>"
				"<button id=\"cmSaveBtn\">Save</button> <button id=\"cmCancelBtn\" class=\"btn-muted\">Cancel</button>"
				"</div></div>"
				"<script src=\"../admin.js\"></script>"
				"</body></html>";

			size_t max_html_len = LWS_SSO_MAX_COOKIE;
			char *pl = malloc(LWS_PRE + max_html_len);
			if (!pl) return -1;
			size_t html_len = (size_t)lws_snprintf(pl + LWS_PRE, max_html_len, html_fmt,
				vhd->ui_css[0] ? "<link rel=\"stylesheet\" href=\"" : "",
				vhd->ui_css[0] ? vhd->ui_css : "",
				vhd->ui_css[0] ? "\">" : "");

			if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, html_len + LWS_PRE) < 0) {
				free(pl);
				return -1;
			}
			free(pl);

			return send_auth_headers(wsi, pss, "text/html", NULL, NULL);
		}

		if (in && (!strcmp((const char *)in, "/device"))) {
			struct lws_jwt_auth *ja = auth_session_jwt(wsi, vhd);
			if (!ja || lws_jwt_auth_query_grant(ja, "*") < 1) {
				if (ja) lws_jwt_auth_destroy(&ja);
				lws_return_http_status(wsi, HTTP_STATUS_FORBIDDEN, "Forbidden");
				return lws_http_transaction_completed(wsi);
			}
			lws_jwt_auth_destroy(&ja);

			const char *html_fmt = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
				"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
				"<title>Authorize Device</title>"
				"%s%s%s"
				"<link rel=\"stylesheet\" href=\"/assets/device.css\">"
				"</head><body><div class=\"card\">"
				"<h2>Authorize Device</h2>"
				"<p>Enter the 8-character code displayed on your device or in the waiting room.</p>"
				"<input type=\"text\" id=\"userCode\" maxlength=\"9\" placeholder=\"XXXX-YYYY\" value=\"%s\" />"
				/*
				 * The csrf cookie is HttpOnly, so
				 * device.js cannot read the double-submit
				 * token out of document.cookie: hand it to
				 * the page here instead, the way
				 * /api/status hands it to auth.js.  The
				 * value is 32 hex chars (enforced by
				 * auth_csrf_get_or_make()), so it cannot
				 * break out of the attribute.
				 */
				"<button id=\"authBtn\" data-csrf=\"%s\">Authorize Device</button>"
				"<div id=\"statusMsg\" class=\"status\"></div>"
				"</div>"
				"<script src=\"/assets/device.js\"></script></body></html>";

			size_t max_html_len = LWS_SSO_MAX_COOKIE;
			char *pl = malloc(LWS_PRE + max_html_len);
			if (!pl) return -1;

			char prefill[32] = {0};
			int pn;

			/*
			 * The urlarg is interpolated into a value="..."
			 * attribute below.  The URI parser refuses control
			 * bytes post-decode (F-018) but '"', '<', '>' and
			 * space all pass, so 'x" autofocus onfocus=...' used
			 * to close the attribute and inject a handler --
			 * reflected XSS at an admin-gated page (and the
			 * README's example config only puts the CSP on the
			 * file mount, not on the callback:// API mount).
			 * A user_code is exactly what generate_user_code()
			 * emits, so accept only that alphabet and drop the
			 * prefill entirely otherwise.
			 */
			lws_get_urlarg_by_name_safe(wsi, "code=", prefill,
						    sizeof(prefill));
			for (pn = 0; prefill[pn]; pn++)
				if (pn >= 9 ||
				    !((prefill[pn] >= 'A' && prefill[pn] <= 'Z') ||
				      (prefill[pn] >= '0' && prefill[pn] <= '9') ||
				      prefill[pn] == '-')) {
					prefill[0] = '\0';
					break;
				}

			char csrf[33];
			int has_csrf = auth_csrf_get_or_make(wsi, vhd, csrf,
							     sizeof(csrf));

			size_t html_len = (size_t)lws_snprintf(pl + LWS_PRE, max_html_len, html_fmt,
				vhd->ui_css[0] ? "<link rel=\"stylesheet\" href=\"" : "",
				vhd->ui_css[0] ? vhd->ui_css : "",
				vhd->ui_css[0] ? "\">" : "", prefill, csrf);

			if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, html_len + LWS_PRE) < 0) {
				free(pl);
				return -1;
			}
			free(pl);

			if (!has_csrf) {
				char cookie_hdr[AUTH_SERVER_CSRF_SC_SZ];

				auth_csrf_set_cookie(cookie_hdr, csrf);

				return send_auth_headers(wsi, pss, "text/html",
							 cookie_hdr, NULL);
			}

			return send_auth_headers(wsi, pss, "text/html", NULL, NULL);
		}

		if (in && (!strcmp((const char *)in, "/.well-known/jwks.json") ||
				   !strcmp((const char *)in, "/jwks.json"))) {
			char buf[1024 + LWS_PRE];
			char *p = buf + LWS_PRE, *end = buf + sizeof(buf) - 1;
			size_t json_len = strlen(vhd->jwks_json);

			if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK, "application/json",
							(lws_filepos_t)json_len, (unsigned char **)&p, (unsigned char *)end))
				return 1;
			if (lws_finalize_write_http_header(wsi, (unsigned char *)buf + LWS_PRE, (unsigned char **)&p, (unsigned char *)end))
				return 1;

			char *pl = malloc(LWS_PRE + json_len + 1);
			if (pl) {
				memcpy(pl + LWS_PRE, vhd->jwks_json, json_len);
				if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, json_len + LWS_PRE) < 0) {
					free(pl);
					return -1;
				}
				free(pl);
			}

			lws_callback_on_writable(wsi);
			return 0;
		}

		/*
		 * The GET form: a top-level navigation the app-side bouncer
		 * links to, which ends in a redirect.  A POST to the same
		 * path falls through to the SPA path below, where
		 * lws_auth_api_logout() can require the CSRF double submit.
		 */
		if (in && (!strncmp((const char *)in, "/logout", 7)) &&
		    !lws_hdr_total_length(wsi, WSI_TOKEN_POST_URI)) {
			lwsl_notice("%s: Hit /logout endpoint. in=%s\n", __func__, (const char *)in);
			char redirect_uri[512] = {0};
			char buf[LWS_SSO_MAX_COOKIE + LWS_PRE];
			char *p = buf + LWS_PRE, *end = buf + sizeof(buf) - 1;

			lws_get_urlarg_by_name_safe(wsi, "redirect_uri=", redirect_uri, sizeof(redirect_uri));
			lws_urldecode(redirect_uri, redirect_uri, sizeof(redirect_uri));
			if (!redirect_uri[0] || !auth_verify_redirect_uri(vhd, NULL, redirect_uri))
				lws_strncpy(redirect_uri, "/", sizeof(redirect_uri));

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
			{
				char lp[128];

				/* a client's redirect_uri can carry a query */
				lwsl_notice("%s: Extracted redirect_uri: %s\n",
					    __func__, lws_http_log_path(lp,
						sizeof(lp), redirect_uri));
			}
#endif

#if defined(LWS_WITH_CUSTOM_HEADERS)
			/*
			 * This GET changes state (it is kept for the top-level
			 * navigation lws-login links to), so it must not be
			 * reachable by a third-party page navigating or
			 * embedding the victim at it.  The browser says where
			 * the navigation came from: a same-site or same-origin
			 * one, or the user typing it (none), is the real
			 * thing; cross-site is refused, with nothing torn
			 * down.  A browser too old to send Sec-Fetch-Site is
			 * taken at its word, as before.
			 */
			{
				char sfs[24];

				if (lws_hdr_custom_copy(wsi, sfs, sizeof(sfs),
							"sec-fetch-site:", 15) > 0 &&
				    !strcmp(sfs, "cross-site")) {
					char html[LWS_PRE + 256];
					int html_len;

					lwsl_wsi_notice(wsi, "logout: cross-site navigation refused");
					html_len = lws_snprintf(html + LWS_PRE, sizeof(html) - LWS_PRE,
						"<html><body>Use the logout control on the site itself.</body></html>");
					if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)html, (size_t)html_len + LWS_PRE) < 0)
						return -1;
					if (lws_add_http_common_headers(wsi, HTTP_STATUS_FORBIDDEN, "text/html", (unsigned int)html_len, (unsigned char **)&p, (unsigned char *)end) ||
					    lws_finalize_http_header(wsi, (unsigned char **)&p, (unsigned char *)end))
						return 1;
					lws_write(wsi, (unsigned char *)buf + LWS_PRE, lws_ptr_diff_size_t(p, buf + LWS_PRE), LWS_WRITE_HTTP_HEADERS);
					lws_callback_on_writable(wsi);
					return 0;
				}
			}
#endif

			auth_server_destroy_refresh_sessions(wsi, vhd);

			char hdr[AUTH_SERVER_CLEAR_COOKIES]
				[AUTH_SERVER_CLEAR_COOKIE_SZ];

			auth_server_clear_session_cookies(vhd, hdr);

			char html[LWS_PRE + 1024];
			char urlenc_path[512];
			int html_len;

			lws_urlencode(urlenc_path, redirect_uri, sizeof(urlenc_path));

			html_len = lws_snprintf(html + LWS_PRE, sizeof(html) - LWS_PRE,
				"<html><head><meta http-equiv=\"refresh\" content=\"0; url=%s\"></head><body>Redirecting to <a href=\"%s\">%s</a></body></html>",
				urlenc_path, urlenc_path, urlenc_path);

			if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)html, (size_t)html_len + LWS_PRE) < 0)
				return -1;

			/* it clears the cookies: not compressed, as above */
			if (lws_http_compression_opt_out(wsi) ||
			    lws_add_http_common_headers(wsi, HTTP_STATUS_SEE_OTHER, "text/html", (unsigned int)html_len, (unsigned char **)&p, (unsigned char *)end))
				return 1;

			if (auth_server_add_clear_cookies(wsi, hdr,
						(unsigned char **)&p,
						(unsigned char *)end))
				return 1;
			if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_LOCATION,
							 (unsigned char *)redirect_uri, (int)strlen(redirect_uri),
							 (unsigned char **)&p, (unsigned char *)end))
				return 1;
			if (lws_finalize_http_header(wsi, (unsigned char **)&p, (unsigned char *)end))
				return 1;

			lwsl_notice("%s: Writing headers and requesting writable callback\n", __func__);
			lws_write(wsi, (unsigned char *)buf + LWS_PRE, lws_ptr_diff_size_t(p, buf + LWS_PRE), LWS_WRITE_HTTP_HEADERS);
			lws_callback_on_writable(wsi);
			return 0;
		}

		if (in && (!strncmp((const char *)in, "/status", 7))) {
			int users_empty = 0;
			int rc;
			sqlite3_stmt *stmt;
			if ((rc = sqlite3_prepare_v2(vhd->db, "SELECT COUNT(*) FROM users", -1, &stmt, NULL)) == SQLITE_OK) {
				int step_rc = sqlite3_step(stmt);
				int count = -1;
				if (step_rc == SQLITE_ROW) {
					count = sqlite3_column_int(stmt, 0);
					if (count == 0)
						users_empty = 1;
				}
				lwsl_info("DB DEBUG: COUNT(*) row query: step_rc=%d (SQLITE_ROW=%d), count=%d -> users_empty=%d\n", step_rc, SQLITE_ROW, count, users_empty);
				sqlite3_finalize(stmt);
			} else {
				lwsl_err("DB DEBUG: sqlite3_prepare_v2 failed: rc=%d\n", rc);
			}

			{
			struct per_session_data__auth_server *pss =
				(struct per_session_data__auth_server *)user;

			if (pss) {
				const char *peer = pss->client_addr;
				int strikes = auth_peer_strikes(vhd, peer);

				char csrf[33];
				int has_csrf = auth_csrf_get_or_make(wsi, vhd,
							csrf, sizeof(csrf));

				int logged_in = 0;
				int is_admin = 0;
				int lacks_grant = 0;
				char sname[128] = {0};
				char user_email[128] = {0};
				char grants[2048] = {0};
				char *gp = grants, *gend = grants + sizeof(grants);
				char logs[LWS_SSO_MAX_COOKIE] = {0};
				lws_get_urlarg_by_name_safe(wsi, "service_name=", sname, sizeof(sname));

				char set_cookie_jwt[LWS_SSO_MAX_COOKIE] = {0};

				if (vhd->cookie_name[0]) {
					uint64_t auth_time;
					int was_refreshed;
					char rnote[256];
					uint32_t suid = auth_session_resolve(
							wsi, vhd, &auth_time,
							&was_refreshed, rnote,
							sizeof(rnote));

					if (suid) {
						logged_in = 1;
						char username[128] = {0};

						sqlite3_stmt *stmt_u;
						if (sqlite3_prepare_v2(vhd->db, "SELECT username FROM users WHERE uid = ?", -1, &stmt_u, NULL) == SQLITE_OK) {
							sqlite3_bind_int(stmt_u, 1, (int)suid);
							if (sqlite3_step(stmt_u) == SQLITE_ROW) {
								lws_strncpy(username, (const char *)sqlite3_column_text(stmt_u, 0), sizeof(username));
								lws_strncpy(user_email, username, sizeof(user_email));
							}
							sqlite3_finalize(stmt_u);
						}

						if (was_refreshed) {
							char jwt[1024];
							size_t jwt_len = sizeof(jwt);
							
							if (!lws_auth_generate_token(vhd, username, suid, auth_time, peer, jwt, &jwt_len) &&
							    lws_http_cookie_compose(set_cookie_jwt,
										    sizeof(set_cookie_jwt),
										    vhd->cookie_name, jwt,
										    vhd->cookie_domain,
										    auth_session_life(vhd,
											auth_time,
											vhd->jwt_validity_secs),
										    NULL) < 0) {
								/* F-048: fail closed, never a truncated tail */
								lwsl_wsi_err(wsi, "%s: %s "
									"Set-Cookie too large for "
									"the composed buffer "
									"(token %d, domain %d)",
									__func__,
									vhd->cookie_name,
									(int)strlen(jwt),
									(int)strlen(vhd->cookie_domain));
								set_cookie_jwt[0] = '\0';
							}
						}

						/* Fetch grants for debugging output */
						int first = 1;
						if (sqlite3_prepare_v2(vhd->db, "SELECT s.name, g.grant_level FROM grants g JOIN services s ON g.service_id = s.service_id WHERE g.uid = ?", -1, &stmt_u, NULL) == SQLITE_OK) {
							sqlite3_bind_int(stmt_u, 1, (int)suid);
							while (sqlite3_step(stmt_u) == SQLITE_ROW) {
								const char *sname_db = (const char *)sqlite3_column_text(stmt_u, 0);
								int gl = sqlite3_column_int(stmt_u, 1);
								if (!strcmp(sname_db, "*") && gl >= 1)
									is_admin = 1;

								if (!first) gp += lws_snprintf(gp, lws_ptr_diff_size_t(gend, gp), ", ");
								first = 0;
								gp += lws_snprintf(gp, lws_ptr_diff_size_t(gend, gp), "\"%s\": %d", sname_db, gl);
							}
							sqlite3_finalize(stmt_u);
						}

						if (sname[0]) {
							lacks_grant = 1;
							if (sqlite3_prepare_v2(vhd->db, "SELECT g.grant_level FROM grants g JOIN services s ON g.service_id = s.service_id WHERE g.uid = ? AND (s.name = ? OR s.name = '*');", -1, &stmt_u, NULL) == SQLITE_OK) {
								sqlite3_bind_int(stmt_u, 1, (int)suid);
								sqlite3_bind_text(stmt_u, 2, sname, -1, SQLITE_TRANSIENT);
								while (sqlite3_step(stmt_u) == SQLITE_ROW) {
									if (sqlite3_column_int(stmt_u, 0) >= 1)
										lacks_grant = 0;
								}
								sqlite3_finalize(stmt_u);
							}
						}

						char *lp = logs, *lend = logs + sizeof(logs);
						int first_log = 1;
						
						if (sqlite3_prepare_v2(vhd->db, "SELECT issue_time, ip_address FROM auth_log WHERE uid = ? ORDER BY issue_time DESC", -1, &stmt_u, NULL) == SQLITE_OK) {
							sqlite3_bind_int(stmt_u, 1, (int)suid);
							while (sqlite3_step(stmt_u) == SQLITE_ROW) {
								if (!first_log) lp += lws_snprintf(lp, lws_ptr_diff_size_t(lend, lp), ", ");
								first_log = 0;
								lp += lws_snprintf(lp, lws_ptr_diff_size_t(lend, lp), "{\"time\": %lld, \"ip\": \"%s\"}",
									(long long)sqlite3_column_int64(stmt_u, 0),
									(const char *)sqlite3_column_text(stmt_u, 1));
							}
							sqlite3_finalize(stmt_u);
						}
					}
				}


#if 0
				{
					char pub64[256];
					(void)lws_b64_encode_string((const char *)vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf,
										(int)vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len, pub64, sizeof(pub64));
					lwsl_notice("auth_server status: MATHEMATICAL PROOF -> JWK path loaded from '%s', Public X-Coord length '%d', Base64 X: '%s'\n",
						vhd->jwk_path[0] ? vhd->jwk_path : "NULL!!!", (int)vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len, pub64);
				}
#endif

				lwsl_info("/status API endpoint returning users_empty=%d, logged_in=%d lacks_grant=%d\n", users_empty, logged_in, lacks_grant);
				pss->http_response_code = HTTP_STATUS_OK;
				char pl[LWS_SSO_MAX_COOKIE + LWS_PRE];
		                int len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
					"{\"users_empty\":%d, \"csrf_token\":\"%s\", \"logged_in\":%d, \"is_admin\":%d, \"lacks_grant\":%d, \"email\":\"%s\", \"strikes\":%d, \"grants\":{%s}, \"logs\":[%s]}",
					users_empty, csrf, logged_in, is_admin, lacks_grant, user_email, strikes, grants, logs);
				if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)len + LWS_PRE) < 0)
					return -1;

				if (!has_csrf) {
					char cookie_hdr[AUTH_SERVER_CSRF_SC_SZ];

					auth_csrf_set_cookie(cookie_hdr, csrf);
					return send_auth_headers(wsi, pss, "application/json", cookie_hdr, set_cookie_jwt[0] ? set_cookie_jwt : NULL);
				}

				return send_auth_headers(wsi, pss, "application/json", set_cookie_jwt[0] ? set_cookie_jwt : NULL, NULL);
			}

                        return 0;
		}
		}

		if (in && !strncmp((const char *)in, "/manifest", 9)) {
			char pl[LWS_SSO_MAX_COOKIE + LWS_PRE];
			char buf[1024 + LWS_PRE];
			char *p = buf + LWS_PRE, *end = buf + sizeof(buf) - 1;

			int json_len = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
				"{\"ui_title\":\"%s\", \"ui_subtitle\":\"%s\", \"ui_new_network\":\"%s\", \"ui_css\":\"%s\"}",
				vhd->ui_title, vhd->ui_subtitle, vhd->ui_new_network, vhd->ui_css);

			if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK, "application/json",
							(lws_filepos_t)json_len, (unsigned char **)&p, (unsigned char *)end))
				return 1;
			if (lws_finalize_write_http_header(wsi, (unsigned char *)buf + LWS_PRE, (unsigned char **)&p, (unsigned char *)end))
				return 1;
			if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)json_len + LWS_PRE) < 0)
				return -1;

			lws_callback_on_writable(wsi);
			return 0;
		}

		if (!strncmp((const char *)in, "/totp_svg", 9)) {
			char hbuf[128];
			if (lws_get_urlarg_by_name_safe(wsi, "h=", hbuf, sizeof(hbuf)) < 0) {
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Missing Hash");
				return lws_http_transaction_completed(wsi);
			}

			sqlite3_stmt *stmt;
			int found = 0;
			char totp[64];
			char email[128];

			/*
			 * Only while the registration is live, and only once
			 * the confirming POST made it the account: the image
			 * is part of the page that answers that POST, and is
			 * the seed itself.  Registrations are only swept at
			 * init and by /api/register, so without the expiry the
			 * seed stayed fetchable until the next restart.
			 */
			if (sqlite3_prepare_v2(vhd->db, "SELECT r.email, r.totp_secret FROM registrations r JOIN users u ON u.username = r.email WHERE r.verify_hash = ? AND r.expires >= ?", -1, &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_text(stmt, 1, hbuf, -1, SQLITE_TRANSIENT);
				sqlite3_bind_int64(stmt, 2, (sqlite_int64)time(NULL));
				if (sqlite3_step(stmt) == SQLITE_ROW) {
					found = 1;
					lws_strncpy(email, (const char *)sqlite3_column_text(stmt, 0), sizeof(email));
					lws_strncpy(totp, (const char *)sqlite3_column_text(stmt, 1), sizeof(totp));
				}
				sqlite3_finalize(stmt);
			}

			if (!found) {
				lws_return_http_status(wsi, HTTP_STATUS_NOT_FOUND, "Not Found");
				return lws_http_transaction_completed(wsi);
			}

			/* Keep the registration alive so duplicate img fetches don't randomly 404 */

			size_t alloc_size = 16384 + LWS_PRE;
			uint8_t *buf = malloc(alloc_size);
			if (!buf) return -1;
			uint8_t *body_start = buf + LWS_PRE;
			uint8_t *body_end = buf + alloc_size - 1;
			uint8_t *p = body_start;

			char uri[256];
			uint8_t tempBuffer[qrcodegen_BUFFER_LEN_MAX];
			uint8_t qrcode[qrcodegen_BUFFER_LEN_MAX];

			lws_snprintf(uri, sizeof(uri), "otpauth://totp/%s:%s?secret=%s&issuer=%s",
				vhd->auth_domain, email, totp, vhd->auth_domain);

			qrcodegen_encodeText(uri, tempBuffer, qrcode, qrcodegen_Ecc_MEDIUM,
				qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX, qrcodegen_Mask_AUTO, true);

			int size = qrcodegen_getSize(qrcode);
			int border = 4;

			p += lws_snprintf((char *)p, lws_ptr_diff_size_t(body_end, p),
				"<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" viewBox=\"0 0 %d %d\" stroke=\"none\">"
				"<rect width=\"100%%\" height=\"100%%\" fill=\"#FFFFFF\"/><path d=\"",
				size + 8, size + 8);

			for (int y = 0; y < size; y++)
				for (int x = 0; x < size; x++)
					if (qrcodegen_getModule(qrcode, x, y)) {
						int run = 1;
						while (x + run < size && qrcodegen_getModule(qrcode, x + run, y))
							run++;
						int w = lws_snprintf((char *)p, lws_ptr_diff_size_t(body_end, p), "M%d,%dh%dv1h-%dz ", x + border, y + border, run, run);
						if (w > 0 && (size_t)w < lws_ptr_diff_size_t(body_end, p))
							p += w;
						x += run - 1;
					}

                        p--;
			p += lws_snprintf((char *)p, lws_ptr_diff_size_t(body_end, p), "\" fill=\"#000000\"/></svg>");
                        // p += lws_snprintf((char *)p, lws_ptr_diff_size_t(body_end, p), "\" fill=\"#000000\"/></svg>\n\n\n");

                        size_t body_len = lws_ptr_diff_size_t(p, body_start);

			uint8_t hdr_buf[8192 + LWS_PRE];
			uint8_t *h_start = hdr_buf + LWS_PRE;
			uint8_t *h_p = h_start;
			uint8_t *h_end = hdr_buf + sizeof(hdr_buf) - 1;
			/* the code encodes a secret: not compressed, as above */
			if (lws_http_compression_opt_out(wsi) ||
			    lws_add_http_common_headers(wsi, HTTP_STATUS_OK, "image/svg+xml", (lws_filepos_t)body_len, &h_p, h_end)) { free(buf); return lws_http_transaction_completed(wsi); }
			if (lws_finalize_write_http_header(wsi, h_start, &h_p, h_end)) { free(buf); return lws_http_transaction_completed(wsi); }

			struct per_session_data__auth_server *pss = (struct per_session_data__auth_server *)user;
			if (pss) {
				if (lws_buflist_append_segment(&pss->tx_buflist, buf, body_len + LWS_PRE) < 0) {
					free(buf);
					return -1;
				}
				lws_callback_on_writable(wsi);
			}
			free(buf);

			if (sqlite3_prepare_v2(vhd->db, "DELETE FROM registrations WHERE verify_hash = ?", -1, &stmt, NULL) == SQLITE_OK) {
				sqlite3_bind_text(stmt, 1, hbuf, -1, SQLITE_TRANSIENT);
				sqlite3_step(stmt);
				sqlite3_finalize(stmt);
			}

			return 0;
		}

		if (!strncmp((const char *)in, "/verify", 7) &&
		    !auth_is_post(wsi)) {
			struct auth_registration r;
			char hbuf[64], csrf[33], cookie_hdr[AUTH_SERVER_CSRF_SC_SZ],
			     pl[4096 + LWS_PRE];
			int has_csrf, n;

			/*
			 * The mailed link only finds the registration and asks
			 * for a POST to confirm it: mail gateways and "safe
			 * link" scanners GET every link in a message before
			 * the user sees it, and a GET that created the account
			 * handed them the TOTP seed and backup codes, locking
			 * the real user out.  Nothing is consumed here.
			 */
			if (lws_get_urlarg_by_name_safe(wsi, "h=", hbuf, sizeof(hbuf)) < 0) {
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Missing Hash");
				return lws_http_transaction_completed(wsi);
			}

			if (auth_registration_lookup(vhd, hbuf, &r)) {
				auth_record_strike(vhd, wsi, pss->client_addr);

				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Invalid or Expired Link");

				return lws_http_transaction_completed(wsi);
			}
			lws_explicit_bzero(&r, sizeof(r));

			/* the confirming POST carries the csrf double submit */
			has_csrf = auth_csrf_get_or_make(wsi, vhd, csrf, sizeof(csrf));

			/*
			 * hbuf matched a stored verify_hash, which is our own
			 * hex, and csrf is 32 hex: neither can leave the
			 * attribute they are composed into
			 */
			n = lws_snprintf(pl + LWS_PRE, sizeof(pl) - LWS_PRE,
				"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Confirm Account</title>"
				"<link rel=\"stylesheet\" href=\"../auth.css\">"
				"%s%s%s"
				"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
				"</head>"
				"<body><div class=\"background-elements\"><div class=\"orb orb-1\"></div><div class=\"orb orb-2\"></div><div class=\"orb orb-3\"></div></div>"
				"<div class=\"auth-container\"><div class=\"glass-panel\"><div class=\"panel-header\"><h1>Confirm Account</h1>"
				"<p>Confirm to create your account.  The next page shows your authenticator setup and backup codes, once only.</p></div>"
				"<form method=\"post\" action=\"verify\">"
				"<input type=\"hidden\" name=\"h\" value=\"%s\">"
				"<input type=\"hidden\" name=\"csrf_token\" value=\"%s\">"
				"<button type=\"submit\" class=\"btn primary-btn\">Confirm Account</button>"
				"</form></div></div></body></html>",
				vhd->ui_css[0] ? "<link rel=\"stylesheet\" href=\"" : "",
				vhd->ui_css[0] ? vhd->ui_css : "",
				vhd->ui_css[0] ? "\">" : "",
				hbuf, csrf);

			pss->http_response_code = HTTP_STATUS_OK;
			if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)pl, (size_t)n + LWS_PRE) < 0)
				return -1;

			if (has_csrf)
				return send_auth_headers(wsi, pss, "text/html", NULL, NULL);

			auth_csrf_set_cookie(cookie_hdr, csrf);

			return send_auth_headers(wsi, pss, "text/html", cookie_hdr, NULL);
		}

		if (!strncmp((const char *)in, "/authorize", 10)) {
			char client_id[128] = {0}, redirect_uri[256] = {0}, response_type[16] = {0}, state[128] = {0};
			char code_challenge[128] = {0}, code_challenge_method[16] = {0};
			char service_name[128] = {0};

			if (lws_get_urlarg_by_name_safe(wsi, "client_id=", client_id, sizeof(client_id)) < 0 ||
			    lws_get_urlarg_by_name_safe(wsi, "redirect_uri=", redirect_uri, sizeof(redirect_uri)) < 0) {
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Missing client_id or redirect_uri");
				return lws_http_transaction_completed(wsi);
			}

#if (_LWS_ENABLED_LOGS & LLL_INFO)
			{
				char lp[128];

				lwsl_info("%s: /authorize client_id='%s' "
					  "redirect_uri='%s'\n", __func__,
					  client_id, lws_http_log_path(lp,
						sizeof(lp), redirect_uri));
			}
#endif

			lws_get_urlarg_by_name_safe(wsi, "response_type=", response_type, sizeof(response_type));
			lws_get_urlarg_by_name_safe(wsi, "state=", state, sizeof(state));
			lws_get_urlarg_by_name_safe(wsi, "code_challenge=", code_challenge, sizeof(code_challenge));
			lws_get_urlarg_by_name_safe(wsi, "code_challenge_method=", code_challenge_method, sizeof(code_challenge_method));

			if (strcmp(response_type, "code")) {
				lwsl_info("%s: /authorize rejected: response_type "
					  "('%s') != 'code'\n", __func__,
					  response_type);
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Unsupported response_type");
				return lws_http_transaction_completed(wsi);
			}

			sqlite3_stmt *stmt;
			int client_valid = auth_verify_redirect_uri(vhd, client_id, redirect_uri);

			if (!client_valid) {
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Invalid client_id or redirect_uri");
				return lws_http_transaction_completed(wsi);
			}

			/*
			 * Resolve who is calling /authorize.  The auth_session cookie is a
			 * signed JWT (not an opaque session id), so validate it via the
			 * JWT helper; if that fails (eg the short-lived JWT has expired,
			 * common when re-authenticating after the app's session lapsed but
			 * the user is still validly logged in here), fall back to the
			 * long-lived auth_refresh_session opaque token -- exactly the
			 * resolution /api/status and /api/sso_exchange use.  Without this
			 * fallback, /authorize bounces a still-logged-in user to /auth,
			 * which (seeing logged_in from /api/status) bounces straight back
			 * to /authorize -> infinite redirect loop.
			 */
			uint32_t session_uid = 0;
			uint64_t session_auth_time = 0;

			if (vhd->cookie_name[0]) {
				int was_refreshed;
				char rnote[256];

				session_uid = auth_session_resolve(wsi, vhd,
						&session_auth_time,
						&was_refreshed, rnote,
						sizeof(rnote));
			}

			if (session_uid) {
				/*
				 * If a service_name is requested, the resolved identity must
				 * hold that grant (or the '*' wildcard) to be authorized for
				 * this service; otherwise force them to the login screen.
				 * Query the grants table by uid rather than the auth_session
				 * JWT, so this works for the refresh-session fallback path
				 * where there is no valid JWT to inspect.
				 */
				lws_get_urlarg_by_name_safe(wsi, "service_name=",
						service_name, sizeof(service_name));
				if (service_name[0]) {
					int has_grant = 0;
					if (sqlite3_prepare_v2(vhd->db,
							"SELECT g.grant_level FROM grants g "
							"JOIN services s ON g.service_id = s.service_id "
							"WHERE g.uid = ? AND (s.name = ? OR s.name = '*')",
							-1, &stmt, NULL) == SQLITE_OK) {
						sqlite3_bind_int(stmt, 1, (int)session_uid);
						sqlite3_bind_text(stmt, 2, service_name,
								  -1, SQLITE_TRANSIENT);
						while (sqlite3_step(stmt) == SQLITE_ROW) {
							if (sqlite3_column_int(stmt, 0) >= 1)
								has_grant = 1;
						}
						sqlite3_finalize(stmt);
					}
					if (!has_grant)
						session_uid = 0;
				}
			}

			if (!session_uid) {
				/*
				 * Anonymous: bounce to the login UI with the OAuth2
				 * params preserved in the query, so auth.js can replay
				 * them to /api/authorize (or /api/login) after the user
				 * authenticates.  The UI lives at the auth server root
				 * ("/", the index.html filesystem mount -- the same URL
				 * lws-login's login_url convention points at); the old
				 * "/auth?..." target assumed a mount that does not
				 * exist in the standard layout and 404'd the whole
				 * login flow.  Values are percent-encoded: they came
				 * decoded out of the request urlargs and are replayed
				 * verbatim into the next Location:, so a '&' or '#'
				 * inside any of them must not be able to reshape the
				 * query.
				 */
				char enc_redirect[768], enc_state[384], enc_cc[384];
				char enc_ccm[48], enc_sn[384];
				char loc[2048];

				lws_urlencode(enc_redirect, redirect_uri, (int)sizeof(enc_redirect));
				lws_urlencode(enc_state, state, (int)sizeof(enc_state));
				lws_urlencode(enc_cc, code_challenge, (int)sizeof(enc_cc));
				lws_urlencode(enc_ccm, code_challenge_method, (int)sizeof(enc_ccm));
				lws_urlencode(enc_sn, service_name, (int)sizeof(enc_sn));

				lws_snprintf(loc, sizeof(loc), "/?client_id=%s&redirect_uri=%s&response_type=code&state=%s&code_challenge=%s&code_challenge_method=%s%s%s",
					client_id, enc_redirect, enc_state, enc_cc, enc_ccm,
					service_name[0] ? "&service_name=" : "", enc_sn);

				uint8_t hdr_buf[8192 + LWS_PRE];
				uint8_t *h_start = hdr_buf + LWS_PRE;
				uint8_t *h_p = h_start;
				uint8_t *h_end = hdr_buf + sizeof(hdr_buf) - 1;
				if (lws_add_http_common_headers(wsi, HTTP_STATUS_FOUND, "text/html", 0, &h_p, h_end) ||
				    lws_add_http_header_by_name(wsi, (unsigned char *)"location:", (unsigned char *)loc, (int)strlen(loc), &h_p, h_end) ||
				    /* headers-only 302: OR in LWS_WRITE_H2_STREAM_END so
				     * the h2/h3 HEADERS frame carries END_STREAM and the
				     * stream completes -- otherwise it hangs open. */
				    lws_finalize_write_http_header_flags(wsi, h_start, &h_p, h_end,
					LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END)) {
					lwsl_notice("%s: /authorize -> /auth header build failed\n",
						    __func__);
					return 1;
				}
				return lws_http_transaction_completed(wsi);
			}

			char code[65];

			if (auth_code_issue(vhd, session_uid,
					    session_auth_time, client_id,
					    redirect_uri, code_challenge,
					    code_challenge_method, code)) {
				lws_return_http_status(wsi,
					HTTP_STATUS_INTERNAL_SERVER_ERROR,
					NULL);
				return lws_http_transaction_completed(wsi);
			}

			char loc[1024];
			char host[128] = {0};
			/*
			 * iss (RFC 9207) must be the issuer URL of the auth server
			 * itself, ie https://auth.warmcat.com -- the oauth2-client
			 * checks it against its remote-auth-url to defeat code mix-up.
			 * Read the request's host portably: WSI_TOKEN_HOST covers h1
			 * and is synthesized from h2/h3 :authority, but be defensive
			 * and fall back to :authority directly, then to the configured
			 * auth-domain, so iss is never "https://" with an empty host
			 * (which the client correctly rejects).
			 */
			if (lws_hdr_copy(wsi, host, sizeof(host), WSI_TOKEN_HOST) <= 0 ||
			    !host[0]) {
#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
				host[0] = '\0';
				if (lws_hdr_copy(wsi, host, sizeof(host),
				                 WSI_TOKEN_HTTP_COLON_AUTHORITY) <= 0 ||
				    !host[0])
#endif
					lws_strncpy(host, vhd->auth_domain,
						    sizeof(host));
			}
			auth_sanitise_host(host, sizeof(host), vhd->auth_domain);

			/*
			 * state is replayed verbatim out of the request
			 * urlargs, which the parser has already decoded: a
			 * '%26' / '%23' in it arrives as a literal '&' / '#'
			 * and, interpolated raw, adds attacker-chosen
			 * parameters to -- or truncates -- the URL the browser
			 * is redirected to, which is exactly how the iss the
			 * client checks (RFC 9207) gets cut off.  Percent-
			 * encode it, like the anonymous branch above already
			 * does and says why.
			 */
			char enc_state[384];

			lws_urlencode(enc_state, state, (int)sizeof(enc_state));
			const char *delim = strchr(redirect_uri, '?') ? "&" : "?";
			lws_snprintf(loc, sizeof(loc), "%s%scode=%s&state=%s&iss=https%%3A%%2F%%2F%s", redirect_uri, delim, code, enc_state, host);

			uint8_t hdr_buf[8192 + LWS_PRE];
			uint8_t *h_start = hdr_buf + LWS_PRE;
				uint8_t *h_p = h_start;
				uint8_t *h_end = hdr_buf + sizeof(hdr_buf) - 1;
				if (lws_add_http_common_headers(wsi, HTTP_STATUS_FOUND, "text/html", 0, &h_p, h_end) ||
				    lws_add_http_header_by_name(wsi, (unsigned char *)"location:", (unsigned char *)loc, (int)strlen(loc), &h_p, h_end) ||
				    /* headers-only 302: needs LWS_WRITE_H2_STREAM_END so the
				     * h2/h3 HEADERS frame carries END_STREAM. */
				    lws_finalize_write_http_header_flags(wsi, h_start, &h_p, h_end,
					LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END)) {
					lwsl_notice("%s: /authorize -> code header build failed\n",
						    __func__);
					return 1;
				}
				return lws_http_transaction_completed(wsi);
			}

		if (in && ((char *)strstr((const char *)in, "login") || (char *)strstr((const char *)in, "logout") || (char *)strstr((const char *)in, "register") || (char *)strstr((const char *)in, "forgot_password") || (char *)strstr((const char *)in, "reset_password") || (char *)strstr((const char *)in, "token") || (char *)strstr((const char *)in, "sso_exchange") || (char *)strstr((const char *)in, "device_auth") || (char *)strstr((const char *)in, "device_approve") || !strncmp((const char *)in, "/verify", 7))) {
			/*
			 * G-106: the csrf double submit proves only that the
			 * requester could choose a cookie the browser sends,
			 * and a form POST is sent with the session cookie from
			 * any same-site page, a sibling host included.  So
			 * every API POST must also come from a page of our
			 * own.  Browsers always send Origin on a POST; the
			 * server-to-server clients (lws-login's renewal, the
			 * oauth2 client's /api/token, device clients) either
			 * send none or name this host, and carry no ambient
			 * browser credential, so a missing Origin is allowed.
			 * Decided here, while the request headers are
			 * certainly still attached.
			 */
			if (lws_http_origin_check(wsi, NULL, 0)) {
				lwsl_wsi_notice(wsi, "%s from %s: refusing a "
						"foreign Origin",
						(const char *)in,
						pss->client_addr);
				if (lws_return_http_status(wsi,
						HTTP_STATUS_FORBIDDEN, NULL))
					return -1;

				return lws_http_transaction_completed(wsi);
			}

			lws_strncpy(pss->requesting_url, (const char *)in, sizeof(pss->requesting_url));

			lwsl_info("%s: Processing POST to '%s'\n", __func__, pss->requesting_url);

			lws_spa_create_info_t i;
			memset(&i, 0, sizeof(i));
			i.param_names = param_names;
			i.count_params = LWS_ARRAY_SIZE(param_names);
			i.max_storage = LWS_SSO_MAX_COOKIE;
			pss->spa = lws_spa_create_via_info(wsi, &i);
			if (!pss->spa) {
				lwsl_err("%s: lws_spa_create_via_info failed\n", __func__);
				return -1;
			}
			lwsl_info("HTTP POST SPA successfully initialized\n");
			return 0;
		}
		lwsl_info("HTTP Request unaccounted for, breaking loop\n");
	break;

	case LWS_CALLBACK_HTTP_BODY:
		if (pss->spa) {
			if (lws_spa_process(pss->spa, in, (int)len)) {
				lwsl_info("HTTP_BODY spa_process failed\n");
				return -1;
			}
			return 0;
		}
		break;

	case LWS_CALLBACK_HTTP_BODY_COMPLETION:
		if (!vhd)
			return -1;
		lwsl_info("HTTP_BODY_COMPLETION: pss->spa=%p resolving "
			  "for '%s'\n", pss->spa, pss->requesting_url);
		if (!pss->spa) {
			lwsl_err("%s: LWS_CALLBACK_HTTP_BODY_COMPLETION called but "
				 "pss->spa is NULL\n", __func__);

			break;
		}
		lws_spa_finalize(pss->spa);

		if ((char *)strstr(pss->requesting_url, "logout"))
			return lws_auth_api_logout(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "device_auth"))
			return lws_auth_api_device_auth(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "device_token"))
			return lws_auth_api_device_token(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "device_approve"))
			return lws_auth_api_device_approve(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "token"))
			return lws_auth_api_token(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "login"))
			return lws_auth_api_login(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "sso_exchange"))
			return lws_auth_api_sso_exchange(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "register"))
			return lws_auth_api_register(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "forgot_password"))
			return lws_auth_api_forgot_password(wsi, vhd, pss);
		else if ((char *)strstr(pss->requesting_url, "reset_password"))
			return lws_auth_api_reset_password(wsi, vhd, pss);
		else if (!strncmp(pss->requesting_url, "/verify", 7))
			return lws_auth_api_verify(wsi, vhd, pss);

		lwsl_err("%s: Unknown requesting URL '%s'\n", __func__, pss->requesting_url);
		break;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (!pss->tx_buflist) /* nothing to write */
                        break;

                uint8_t *p;
                size_t bytes = lws_buflist_next_segment_len(&pss->tx_buflist, &p);
                if (bytes <= 0)
                        break;

		/*
		 * lws_write() either takes the whole buffer (buffering any
		 * part the socket would not, itself) or fails: a short count
		 * is not a partial send to resume.  Resuming it by consuming
		 * only the written part would have left the segment's LWS_PRE
		 * padding consumed and the next write skipping LWS_PRE bytes
		 * of payload instead.
		 */
                int m = lws_write(wsi, p + LWS_PRE, (unsigned int)(bytes - LWS_PRE), LWS_WRITE_HTTP_FINAL);
                if (m != (int)(bytes - LWS_PRE)) {
			lwsl_wsi_err(wsi, "write %d of %d", m,
				     (int)(bytes - LWS_PRE));
                        return -1;
		}

                lws_buflist_use_segment(&pss->tx_buflist, bytes);

                if (lws_buflist_next_segment_len(&pss->tx_buflist, &p)) {
                        lws_callback_on_writable(wsi);
                        return 0;
                }

                return lws_http_transaction_completed(wsi);

	case LWS_CALLBACK_SERVER_WRITEABLE:
	{
		/* also where auth_admin_ws_recheck_all() lands */
		if (!vhd || auth_admin_ws_revoked(wsi, vhd, pss))
			return -1;

		if (!pss->tx_buflist)
			break;

		uint8_t *txp;
		size_t txb = lws_buflist_next_segment_len(&pss->tx_buflist, &txp);

		if (txb > LWS_PRE) {
			int m = lws_write(wsi, txp + LWS_PRE, (unsigned int)(txb - LWS_PRE), LWS_WRITE_TEXT);
			if (m < 0) return -1;
			lws_buflist_use_segment(&pss->tx_buflist, txb);
		} else {
			lws_buflist_use_segment(&pss->tx_buflist, txb);
		}

		if (lws_buflist_next_segment_len(&pss->tx_buflist, &txp))
			lws_callback_on_writable(wsi);

		return 0;
	}

	case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION:
	{
		struct lws_jwt_auth *ja;
		int gl;

		if (!vhd)
			/* not initialized on this vhost, see HTTP above */
			return 1;

		if (auth_admin_ws_origin_ok(wsi)) {
			lwsl_wsi_notice(wsi, "admin ws refused: Origin is not "
					     "this vhost");
			return 1;
		}

		ja = auth_session_jwt(wsi, vhd);
		gl = ja ? lws_jwt_auth_query_grant(ja, "*") : -1;

		lwsl_notice("%s: FILTER_PROTOCOL_CONNECTION: ja=%p, wildcard grant level=%d\n",
			    __func__, ja, gl);

		if (!ja || gl < 1) {
			if (ja) lws_jwt_auth_destroy(&ja);
			lwsl_info("WS connection rejected: missing administrative wildcard grant\n");
			return 1;
		}

		/*
		 * Keep what the ops have to re-check the session against: the
		 * cookie is not available to them
		 */
		pss->ws_uid = lws_jwt_auth_get_uid(ja);
		pss->ws_sec = lws_jwt_auth_get_sec(ja);
		pss->ws_exp = lws_jwt_auth_get_exp(ja);
		lws_strncpy(pss->ws_did, lws_jwt_auth_get_did(ja) ?
				lws_jwt_auth_get_did(ja) : "",
			    sizeof(pss->ws_did));
		lws_jwt_auth_destroy(&ja);

		/* the token's grants claim, and the grants table now */
		if (!auth_uid_is_admin(vhd, pss->ws_uid)) {
			lwsl_wsi_notice(wsi, "admin ws refused: uid %u no "
					"longer holds '*'", pss->ws_uid);
			return 1;
		}

		return 0;
	}

	case LWS_CALLBACK_ESTABLISHED:
		lws_set_timer_usecs(wsi, AUTH_ADMIN_WS_RECHECK_US);
		break;

	case LWS_CALLBACK_TIMER:
		if (!vhd || auth_admin_ws_revoked(wsi, vhd, pss))
			return -1;
		lws_set_timer_usecs(wsi, AUTH_ADMIN_WS_RECHECK_US);
		break;

	case LWS_CALLBACK_RECEIVE:
	{
		auth_grant_edit_t edit_g[AUTH_EDIT_MAX_GRANTS];
		const char *edit_err = NULL;
		char op[32] = {0};
		int req_uid = -1, edit_n = 0;
		char new_grants[2048] = {0};

		char *gp;

		if (!vhd)
			return -1;

		/* the session behind the socket must still be an admin one */
		if (auth_admin_ws_revoked(wsi, vhd, pss))
			return -1;

		/*
		 * The ws role NUL-terminates a non-empty message for us, an
		 * empty one it does not, and there is nothing to do for it
		 */
		if (!len)
			break;
		if ((gp = (char *)strstr((const char *)in, "\"op\":\""))) {
			gp += 6;
			int i = 0;
			while (*gp && *gp != '"' && i < 31) op[i++] = *gp++;
		}
		if ((gp = (char *)strstr((const char *)in, "\"uid\":"))) {
			gp += 6;
			while (*gp == ' ' || *gp == '"') gp++;
			req_uid = atoi(gp);
		}
		if ((gp = (char *)strstr((const char *)in, "\"grants\":\""))) {
			gp += 10;
			int i = 0;
			while (*gp && *gp != '"' && i < (int)sizeof(new_grants) - 1)
				new_grants[i++] = *gp++;
		}

		char client_id[64] = {0};
		char client_name[64] = {0};
		char redirect_uris[512] = {0};

		if ((gp = (char *)strstr((const char *)in, "\"client_id\":\""))) {
			gp += 13;
			int i = 0;
			while (*gp && *gp != '"' && i < 63) client_id[i++] = *gp++;
		}
		if ((gp = (char *)strstr((const char *)in, "\"name\":\""))) {
			gp += 8;
			int i = 0;
			while (*gp && *gp != '"' && i < 63) client_name[i++] = *gp++;
		}
		if ((gp = (char *)strstr((const char *)in, "\"redirect_uris\":\""))) {
			gp += 17;
			int i = 0;
			while (*gp && *gp != '"' && i < 511) redirect_uris[i++] = *gp++;
		}
		if (!strncmp(op, "client_", 7) || !strcmp(op, "clients_list")) {
			if (!strcmp(op, "client_delete") && client_id[0]) {
				sqlite3_stmt *stmt;
				if (sqlite3_prepare_v2(vhd->db, "DELETE FROM oauth_clients WHERE client_id=?", -1, &stmt, NULL) == SQLITE_OK) {
					sqlite3_bind_text(stmt, 1, client_id, -1, SQLITE_TRANSIENT);
					sqlite3_step(stmt);
					sqlite3_finalize(stmt);
				}
			} else if (!strcmp(op, "client_edit") && client_id[0]) {
				sqlite3_stmt *stmt;
				if (sqlite3_prepare_v2(vhd->db, "UPDATE oauth_clients SET name=?, redirect_uris=? WHERE client_id=?", -1, &stmt, NULL) == SQLITE_OK) {
					int rc;
					sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
					sqlite3_bind_text(stmt, 2, redirect_uris, -1, SQLITE_TRANSIENT);
					sqlite3_bind_text(stmt, 3, client_id, -1, SQLITE_TRANSIENT);
					rc = sqlite3_step(stmt);
					if (rc != SQLITE_DONE)
						lwsl_err("%s: UPDATE on cid '%s' failed with sqlite3 code %d\n", __func__, client_id, rc);
					sqlite3_finalize(stmt);
				} else {
					lwsl_err("%s: sqlite3_prepare_v2 for client_edit failed\n", __func__);
				}
			} else if (!strcmp(op, "client_create") && client_id[0]) {
				sqlite3_stmt *stmt;
				if (sqlite3_prepare_v2(vhd->db, "INSERT OR IGNORE INTO oauth_clients (client_id, name, redirect_uris, client_secret_hash) VALUES (?, ?, ?, '')", -1, &stmt, NULL) == SQLITE_OK) {
					sqlite3_bind_text(stmt, 1, client_id, -1, SQLITE_TRANSIENT);
					sqlite3_bind_text(stmt, 2, client_name, -1, SQLITE_TRANSIENT);
					sqlite3_bind_text(stmt, 3, redirect_uris, -1, SQLITE_TRANSIENT);
					sqlite3_step(stmt);
					sqlite3_finalize(stmt);
				}
			}

			size_t alloc_sz = 16384 + LWS_PRE;
			char *b = malloc(alloc_sz);
			if (b) {
				char *o = b + LWS_PRE, *end = b + alloc_sz - 1;
				sqlite3_stmt *stmt;
				int first = 1;

				o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "{\"op\":\"clients_list_reply\",\"clients\":[");
				if (sqlite3_prepare_v2(vhd->db, "SELECT client_id, name, redirect_uris FROM oauth_clients", -1, &stmt, NULL) == SQLITE_OK) {
					while (sqlite3_step(stmt) == SQLITE_ROW) {
						const char *cid = (const char *)sqlite3_column_text(stmt, 0);
						const char *cn = (const char *)sqlite3_column_text(stmt, 1);
						const char *ru = (const char *)sqlite3_column_text(stmt, 2);
						if (!first) o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), ",");
						first = 0;
						o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "{\"client_id\":\"%s\",\"name\":\"%s\",\"redirect_uris\":\"%s\"}",
							cid ? cid : "", cn ? cn : "", ru ? ru : "");
					}
					sqlite3_finalize(stmt);
				}
				o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "]}");
				if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)b, (lws_ptr_diff_size_t(o, b))) >= 0) {
					lws_callback_on_writable(wsi);
				}
				free(b);
			}
			break;
		}

		if (!strcmp(op, "device_revoke") && req_uid > 0 && client_id[0]) {
			/*
			 * Revoke one device token without touching the
			 * account's other sessions: the token's "did" names
			 * the devices row, which auth_session_jwt() checks on
			 * every use.  The device id travels in "client_id".
			 */
			sqlite3_stmt *s;

			if (sqlite3_prepare_v2(vhd->db, "DELETE FROM devices WHERE device_id=? AND uid=?", -1, &s, NULL) == SQLITE_OK) {
				sqlite3_bind_text(s, 1, client_id, -1, SQLITE_TRANSIENT);
				sqlite3_bind_int(s, 2, req_uid);
				if (sqlite3_step(s) == SQLITE_DONE)
					lwsl_wsi_notice(wsi, "admin: device %s of uid %d revoked (%d row)",
							client_id, req_uid, sqlite3_changes(vhd->db));
				sqlite3_finalize(s);
			}
		} else if (!strcmp(op, "delete") && req_uid > 0) {
			int has_star = 0;
			sqlite3_stmt *s;
			if (sqlite3_prepare_v2(vhd->db, "SELECT 1 FROM grants g JOIN services svc ON g.service_id = svc.service_id WHERE g.uid=? AND svc.name='*'", -1, &s, NULL) == SQLITE_OK) {
				sqlite3_bind_int(s, 1, req_uid);
				if (sqlite3_step(s) == SQLITE_ROW) has_star = 1;
				sqlite3_finalize(s);
			}
			if (!has_star) {
				char dq[256];
				sqlite3_exec(vhd->db, "BEGIN TRANSACTION;", NULL, NULL, NULL);
				lws_snprintf(dq, sizeof(dq), "DELETE FROM auth_sessions WHERE uid=%d", req_uid); sqlite3_exec(vhd->db, dq, NULL, NULL, NULL);
				lws_snprintf(dq, sizeof(dq), "DELETE FROM oauth_codes WHERE uid=%d", req_uid); sqlite3_exec(vhd->db, dq, NULL, NULL, NULL);
				lws_snprintf(dq, sizeof(dq), "DELETE FROM grants WHERE uid=%d", req_uid); sqlite3_exec(vhd->db, dq, NULL, NULL, NULL);
				lws_snprintf(dq, sizeof(dq), "DELETE FROM users WHERE uid=%d", req_uid); sqlite3_exec(vhd->db, dq, NULL, NULL, NULL);
				sqlite3_exec(vhd->db, "COMMIT;", NULL, NULL, NULL);
				auth_admin_ws_recheck_all(vhd);
			}
		} else if (!strcmp(op, "edit") && req_uid > 0 &&
			   (edit_n = auth_parse_grants_edit(new_grants, edit_g,
						AUTH_EDIT_MAX_GRANTS)) < 0) {
			lwsl_wsi_warn(wsi, "uid %d: grants edit refused, it "
				      "doesn't parse", req_uid);
			edit_err = "Grants not changed: give service:level, "
				   "separated by , or ;";
		} else if (!strcmp(op, "edit") && req_uid > 0) {
			sqlite3_exec(vhd->db, "BEGIN TRANSACTION;", NULL, NULL, NULL);
			char eq[256];
			lws_snprintf(eq, sizeof(eq), "DELETE FROM grants WHERE uid=%d", req_uid);
			sqlite3_exec(vhd->db, eq, NULL, NULL, NULL);
			/*
			 * The account's live tokens carry its old grants in
			 * their "grants" claim, which /admin, /device and this
			 * ws gate on, so a demotion would not take effect
			 * until they expired.  Move its session epoch on so
			 * they stop being accepted: a refresh session mints a
			 * new token with the grants as edited.
			 */
			lws_snprintf(eq, sizeof(eq), "UPDATE users SET "
				     "session_epoch = session_epoch + 1 "
				     "WHERE uid=%d", req_uid);
			sqlite3_exec(vhd->db, eq, NULL, NULL, NULL);

			for (int gi = 0; gi < edit_n; gi++) {
				const char *sn = edit_g[gi].name;
				sqlite3_stmt *s2;

				if (sqlite3_prepare_v2(vhd->db, "INSERT OR IGNORE INTO services (name) VALUES (?)", -1, &s2, NULL) == SQLITE_OK) {
					sqlite3_bind_text(s2, 1, sn, -1, SQLITE_TRANSIENT);
					sqlite3_step(s2);
					sqlite3_finalize(s2);
				}
				if (sqlite3_prepare_v2(vhd->db, "INSERT INTO grants (uid, service_id, grant_level) VALUES (?, (SELECT service_id FROM services WHERE name=?), ?)", -1, &s2, NULL) == SQLITE_OK) {
					sqlite3_bind_int(s2, 1, req_uid);
					sqlite3_bind_text(s2, 2, sn, -1, SQLITE_TRANSIENT);
					sqlite3_bind_int(s2, 3, edit_g[gi].level);
					sqlite3_step(s2);
					sqlite3_finalize(s2);
				}
			}
			sqlite3_exec(vhd->db, "COMMIT;", NULL, NULL, NULL);
			auth_admin_ws_recheck_all(vhd);
		}

		size_t alloc_sz = 65536 + LWS_PRE;
		char *b = malloc(alloc_sz);
		if (b) {
			char *o = b + LWS_PRE, *end = b + alloc_sz - 1;
			sqlite3_stmt *stmt;
			int first = 1;

			/* edit_err is one of our own constant strings */
			o += lws_snprintf(o, lws_ptr_diff_size_t(end, o),
					  "{\"op\":\"list_reply\",%s%s%s"
					  "\"users\":[", edit_err ? "\"error\":\"" : "",
					  edit_err ? edit_err : "",
					  edit_err ? "\"," : "");

			if (sqlite3_prepare_v2(vhd->db, "SELECT uid, username FROM users", -1, &stmt, NULL) == SQLITE_OK) {
				while (sqlite3_step(stmt) == SQLITE_ROW) {
					int uid = sqlite3_column_int(stmt, 0);
					const char *un = (const char *)sqlite3_column_text(stmt, 1);

					if (!first) o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), ",");
					first = 0;

					o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "{\"uid\":%d,\"user\":\"%s\",\"grants\":{", uid, un);

					sqlite3_stmt *gstmt;
					int gfirst = 1;
					if (sqlite3_prepare_v2(vhd->db, "SELECT s.name, g.grant_level FROM grants g JOIN services s ON g.service_id = s.service_id WHERE g.uid=?", -1, &gstmt, NULL) == SQLITE_OK) {
						sqlite3_bind_int(gstmt, 1, uid);
						while (sqlite3_step(gstmt) == SQLITE_ROW) {
							const char *sn = (const char *)sqlite3_column_text(gstmt, 0);
							int gl = sqlite3_column_int(gstmt, 1);
							if (!gfirst) o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), ",");
							gfirst = 0;
							o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "\"%s\":%d", sn, gl);
						}
						sqlite3_finalize(gstmt);
					}
					o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "}}");
				}
				sqlite3_finalize(stmt);
			}
			o += lws_snprintf(o, lws_ptr_diff_size_t(end, o), "]}");
			if (lws_buflist_append_segment(&pss->tx_buflist, (uint8_t *)b, (lws_ptr_diff_size_t(o, b))) < 0) {
				free(b);
				return -1;
			}
			free(b);
			lws_callback_on_writable(wsi);
		}
		break;
	}

	case LWS_CALLBACK_HTTP_DROP_PROTOCOL:
		/*
		 * The protocol bind lasts one http transaction, not one
		 * connection: on an h1 keep-alive,
		 * lws_http_transaction_completed() rebinds to protocols[0] and
		 * lws_bind_protocol() then frees the whole pss.  Anything the
		 * transaction allocated must be released here -- otherwise
		 * every POST to /api/login etc leaked its ~4KB lws_spa (no
		 * credentials, CSRF token or valid body needed, since the spa
		 * is created in LWS_CALLBACK_HTTP before any check runs), and
		 * CLOSED_HTTP only ever saw the *next* transaction's fresh pss.
		 */
		if (pss && pss->spa) {
			lws_spa_destroy(pss->spa);
			pss->spa = NULL;
		}
		if (pss && pss->tx_buflist)
			lws_buflist_destroy_all_segments(&pss->tx_buflist);
		break;

	case LWS_CALLBACK_CLOSED_HTTP:
		lwsl_info("CLOSED_HTTP wsi=%p\n", wsi);
		if (pss && pss->spa) {
			lws_spa_destroy(pss->spa);
			pss->spa = NULL;
		}
		if (pss && pss->tx_buflist)
			lws_buflist_destroy_all_segments(&pss->tx_buflist);
		break;

        default:
		break;
	}

        return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* ------------------------------------------------------------ lws-auth-feed */

/*
 * The lws-auth-feed ws protocol tells each subscribing lws-login what it needs
 * to know about our records (see ../lws-auth-feed.h), so lws-login never opens
 * our database or holds our private key, and can live on another host.
 *
 * A snapshot is one JSON object, built from the database and sent whole as
 * one ws message, once when a subscriber connects and again whenever the
 * records it is built from change.  Every subscriber sends the same snapshot,
 * so it is built once and shared, refcounted, by the connections still
 * sending it.
 */

typedef struct auth_feed_snap {
	uint64_t		gen;
	size_t			len;
	int			refcount;
	/* the JSON follows */
} auth_feed_snap_t;

#define auth_feed_snap_json(_s) ((const char *)&(_s)[1])

/* how often we look for changes to the records */
#define AUTH_FEED_CHECK_US	(1 * LWS_US_PER_SEC)
/* the most of a snapshot we put in one ws fragment */
#define AUTH_FEED_FRAG		4096

struct pss_auth_feed {
	auth_feed_snap_t	*snap;		/* the one we are sending */
	size_t			pos;		/* how much of it is sent */
	uint64_t		sent_gen;	/* last one sent whole */
	char			subscribed;
};

static void
auth_feed_snap_unref(auth_feed_snap_t **ps)
{
	if (*ps && !--(*ps)->refcount)
		free(*ps);
	*ps = NULL;
}

static const char *
auth_feed_strdup(struct lwsac **ac, const unsigned char *s)
{
	size_t n = strlen((const char *)(s ? s : (const unsigned char *)""));
	char *p = lwsac_use(ac, n + 1, 4096);

	if (p)
		memcpy(p, s ? (const char *)s : "", n + 1);

	return p;
}

/*
 * Read what lws-login needs out of the database, and render it as a new
 * snapshot (with a refcount of one, held by the caller).  NULL on failure.
 */
static auth_feed_snap_t *
auth_feed_build(struct per_vhost_data__auth_server *vhd)
{
	char pub[LWS_SSO_MAX_COOKIE];
	lws_struct_serialize_t *js;
	lws_struct_json_serialize_result_t r;
	auth_feed_snap_t *s = NULL, *s1;
	size_t cap = 8192, w;
	struct lwsac *ac = NULL;
	lws_auth_feed_t feed;
	sqlite3_stmt *stmt;
	int plen = sizeof(pub);

	memset(&feed, 0, sizeof(feed));

	/* a symmetric key has no public half to give away */
	if (vhd->jwk.kty != LWS_GENCRYPTO_KTY_OCT &&
	    lws_jwk_export(&vhd->jwk, LWSJWKF_EXPORT_NOCRLF, pub, &plen) > 0)
		feed.jwk = pub;

	if (sqlite3_prepare_v2(vhd->db, "SELECT uid, session_epoch FROM users",
			       -1, &stmt, NULL) != SQLITE_OK)
		goto bail;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		lws_auth_feed_user_t *u = lwsac_use_zero(&ac, sizeof(*u), 4096);

		if (!u) {
			sqlite3_finalize(stmt);
			goto bail;
		}
		u->uid = (uint64_t)sqlite3_column_int64(stmt, 0);
		u->sec = (uint64_t)(uint32_t)sqlite3_column_int64(stmt, 1);
		lws_dll2_add_tail(&u->list, &feed.users);
	}
	sqlite3_finalize(stmt);

	if (sqlite3_prepare_v2(vhd->db, "SELECT g.uid, s.name, g.grant_level "
			       "FROM grants g JOIN services s ON g.service_id "
			       "= s.service_id", -1, &stmt, NULL) != SQLITE_OK)
		goto bail;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		lws_auth_feed_grant_t *g = lwsac_use_zero(&ac, sizeof(*g), 4096);

		if (!g || !(g->svc = auth_feed_strdup(&ac,
					sqlite3_column_text(stmt, 1)))) {
			sqlite3_finalize(stmt);
			goto bail;
		}
		g->uid = (uint64_t)sqlite3_column_int64(stmt, 0);
		g->level = sqlite3_column_int64(stmt, 2);
		lws_dll2_add_tail(&g->list, &feed.grants);
	}
	sqlite3_finalize(stmt);

	if (sqlite3_prepare_v2(vhd->db, "SELECT device_id, uid FROM devices",
			       -1, &stmt, NULL) != SQLITE_OK)
		goto bail;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		lws_auth_feed_device_t *d = lwsac_use_zero(&ac, sizeof(*d),
							   4096);

		if (!d || !(d->did = auth_feed_strdup(&ac,
					sqlite3_column_text(stmt, 0)))) {
			sqlite3_finalize(stmt);
			goto bail;
		}
		d->uid = (uint64_t)sqlite3_column_int64(stmt, 1);
		lws_dll2_add_tail(&d->list, &feed.devices);
	}
	sqlite3_finalize(stmt);

	if (sqlite3_prepare_v2(vhd->db, "SELECT redirect_uris FROM "
			       "oauth_clients", -1, &stmt, NULL) != SQLITE_OK)
		goto bail;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		lws_auth_feed_ruris_t *ru = lwsac_use_zero(&ac, sizeof(*ru),
							   4096);

		if (!ru || !(ru->uris = auth_feed_strdup(&ac,
					sqlite3_column_text(stmt, 0)))) {
			sqlite3_finalize(stmt);
			goto bail;
		}
		lws_dll2_add_tail(&ru->list, &feed.ruris);
	}
	sqlite3_finalize(stmt);

	js = lws_struct_json_serialize_create(lsm_auth_feed_schema,
				LWS_ARRAY_SIZE(lsm_auth_feed_schema), 0, &feed);
	if (!js)
		goto bail;

	s = malloc(sizeof(*s) + cap);
	if (!s)
		goto bail_js;
	s->len = 0;

	do {
		if (cap - s->len < 1024) {
			cap *= 2;
			s1 = realloc(s, sizeof(*s) + cap);
			if (!s1)
				goto bail_js;
			s = s1;
		}
		r = lws_struct_json_serialize(js, (uint8_t *)&s[1] + s->len,
					      cap - s->len, &w);
		s->len += w;
	} while (r == LSJS_RESULT_CONTINUE);

	lws_struct_json_serialize_destroy(&js);
	lwsac_free(&ac);

	if (r != LSJS_RESULT_FINISH) {
		free(s);
		return NULL;
	}

	s->refcount = 1;

	return s;

bail_js:
	lws_struct_json_serialize_destroy(&js);
	free(s);
bail:
	lwsac_free(&ac);
	lwsl_vhost_err(vhd->vhost, "unable to build the auth feed snapshot");

	return NULL;
}

/*
 * Every second, if anything in the database changed, build a snapshot and if
 * it differs from the one we have, give it to every subscriber.
 *
 * sqlite3_total_changes() counts our own writes, and PRAGMA data_version
 * changes when another connection writes the database, eg an admin with the
 * sqlite3 shell.  Most of our writes (logins, the audit log) change nothing
 * that is in the snapshot, which is why it is compared before it is sent.
 */
static void
auth_feed_check(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__auth_server *vhd = lws_container_of(sul,
			struct per_vhost_data__auth_server, sul_feed);
	int changes = sqlite3_total_changes(vhd->db), dv = -1;
	auth_feed_snap_t *s;
	sqlite3_stmt *stmt;

	if (sqlite3_prepare_v2(vhd->db, "PRAGMA data_version", -1, &stmt,
			       NULL) == SQLITE_OK) {
		if (sqlite3_step(stmt) == SQLITE_ROW)
			dv = sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);
	}

	if (vhd->feed_snap && changes == vhd->feed_changes &&
	    dv == vhd->feed_data_version)
		goto again;

	s = auth_feed_build(vhd);
	if (!s)
		goto again; /* try again next time, and keep the old one */

	vhd->feed_changes = changes;
	vhd->feed_data_version = dv;

	if (vhd->feed_snap && vhd->feed_snap->len == s->len &&
	    !memcmp(auth_feed_snap_json(vhd->feed_snap),
		    auth_feed_snap_json(s), s->len)) {
		/* nothing a subscriber cares about changed */
		free(s);
		goto again;
	}

	s->gen = vhd->feed_snap ? vhd->feed_snap->gen + 1 : 1;
	auth_feed_snap_unref(&vhd->feed_snap);
	vhd->feed_snap = s;

	lwsl_vhost_info(vhd->vhost, "auth feed snapshot %llu, %llu bytes",
			(unsigned long long)s->gen, (unsigned long long)s->len);

	lws_callback_on_writable_all_protocol_vhost(vhd->vhost,
			lws_vhost_name_to_protocol(vhd->vhost,
						   LWS_AUTH_FEED_PROTOCOL));

again:
	lws_sul_schedule(vhd->context, 0, &vhd->sul_feed, auth_feed_check,
			 AUTH_FEED_CHECK_US);
}

static struct per_vhost_data__auth_server *
auth_feed_vhd(struct lws *wsi)
{
	struct lws_vhost *vh = lws_get_vhost(wsi);

	return (struct per_vhost_data__auth_server *)lws_protocol_vh_priv_get(
			vh, lws_vhost_name_to_protocol(vh, "lws-auth-server"));
}

/*
 * The subscriber must present the feed secret as a bearer token.  It is the
 * only thing standing between anybody who can reach us and the list of our
 * users and their grants.
 */
static int
auth_feed_authorized(struct lws *wsi, struct per_vhost_data__auth_server *vhd)
{
	char hdr[16 + LWS_AUTH_FEED_SECRET_MAX + 1];
	size_t sl = strlen(vhd->feed_secret);
	int n;

	n = lws_hdr_copy(wsi, hdr, sizeof(hdr), WSI_TOKEN_HTTP_AUTHORIZATION);
	if (n <= 7 || strncmp(hdr, "Bearer ", 7) || (size_t)n - 7 != sl ||
	    lws_timingsafe_bcmp(hdr + 7, vhd->feed_secret, (uint32_t)sl)) {
		lws_explicit_bzero(hdr, sizeof(hdr));
		return 0;
	}

	lws_explicit_bzero(hdr, sizeof(hdr));

	return 1;
}

static int
callback_auth_feed(struct lws *wsi, enum lws_callback_reasons reason,
		   void *user, void *in, size_t len)
{
	struct pss_auth_feed *pss = (struct pss_auth_feed *)user;
	struct per_vhost_data__auth_server *vhd;
	uint8_t buf[LWS_PRE + AUTH_FEED_FRAG];
	size_t chunk;
	int first, last;

	switch (reason) {
	case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION:
		vhd = auth_feed_vhd(wsi);
		if (!vhd || !vhd->feed_secret[0]) {
			lwsl_wsi_notice(wsi, "auth feed is not enabled here");
			return 1;
		}
		if (!auth_feed_authorized(wsi, vhd)) {
#if (_LWS_ENABLED_LOGS & LLL_WARN)
			char peer[64], plog[LWS_PEER_DESC_LEN + 64];

			/* refused either way: this only names it in the log */
			(void)auth_client_address(wsi, vhd, peer, sizeof(peer));
			lwsl_wsi_warn(wsi, "auth feed subscription from %s "
				      "without the feed secret refused",
				      auth_peer_log(wsi, peer, plog, sizeof(plog)));
#endif
			return 1;
		}
		break;

	case LWS_CALLBACK_ESTABLISHED:
		vhd = auth_feed_vhd(wsi);
		if (!vhd)
			return -1;
		pss->subscribed = 1;
		lwsl_wsi_notice(wsi, "auth feed subscriber connected");
		if (vhd->feed_snap)
			lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_RECEIVE:
		/* subscribers have nothing to say */
		return -1;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		vhd = auth_feed_vhd(wsi);
		if (!vhd || !pss->subscribed)
			return -1;

		if (!pss->snap) {
			/* anything newer than we last sent? */
			if (!vhd->feed_snap ||
			    vhd->feed_snap->gen == pss->sent_gen)
				break;
			pss->snap = vhd->feed_snap;
			pss->snap->refcount++;
			pss->pos = 0;
		}

		chunk = pss->snap->len - pss->pos;
		if (chunk > AUTH_FEED_FRAG)
			chunk = AUTH_FEED_FRAG;
		first = !pss->pos;
		last = pss->pos + chunk == pss->snap->len;

		memcpy(buf + LWS_PRE, auth_feed_snap_json(pss->snap) + pss->pos,
		       chunk);
		if (lws_write(wsi, buf + LWS_PRE, chunk,
			      (enum lws_write_protocol)lws_write_ws_flags(
					LWS_WRITE_TEXT, first, last)) <
							(int)chunk)
			return -1;

		pss->pos += chunk;
		if (last) {
			pss->sent_gen = pss->snap->gen;
			auth_feed_snap_unref(&pss->snap);
		}

		/* more of this one, or a newer one meanwhile */
		if (!last || vhd->feed_snap->gen != pss->sent_gen)
			lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLOSED:
		auth_feed_snap_unref(&pss->snap);
		break;

	default:
		break;
	}

	return 0;
}

#define LWS_PLUGIN_PROTOCOL_AUTH_SERVER \
	{ \
		"lws-auth-server", \
		callback_auth_server, \
		sizeof(struct per_session_data__auth_server), \
		1024, \
		0, NULL, 0 \
	}

#if !defined (LWS_PLUGIN_STATIC)
static const struct lws_protocols protocols[] = {
	LWS_PLUGIN_PROTOCOL_AUTH_SERVER,
	{
		.name			= LWS_AUTH_FEED_PROTOCOL,
		.callback		= callback_auth_feed,
		.per_session_data_size	= sizeof(struct pss_auth_feed),
		.rx_buffer_size		= 256,
	},
};

LWS_VISIBLE const lws_plugin_protocol_t lws_auth_server = {
	.hdr = {
		.name = "LWS Auth Server API",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC,
		.priority = 1000,
	},
	.protocols = protocols,
	.count_protocols = LWS_ARRAY_SIZE(protocols),
	.extensions = NULL,
	.count_extensions = 0,
};
#endif
