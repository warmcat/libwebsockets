/*
 * lws-api-test-jose - JWT claims
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws_jwt_token_sanity() judges the claims of a JWT whose signature was
 * already good.  What it must hold to:
 *
 *  - only the members of the claims object itself are claims, whatever is
 *    nested in the token ahead of them, and however a member name is spelled
 *
 *  - a claim it judges appears once, with the JSON type RFC7519 gives it
 *
 *  - times are whole JSON numbers of seconds, perhaps with a fraction: no
 *    sign, no exponent, nothing that doesn't fit
 *
 *  - "aud" may be an array, one of whose strings is us
 *
 *  - the subject comes back as the issuer was given it, or not at all
 *
 *  - nothing past in_len is read: every case is given as an exactly-sized
 *    heap copy with no terminating NUL, for the sanitizers to judge
 *
 * And a signed token has one spelling.  RFC7515 2 has each part as base64url
 * with no padding, whitespace or other characters; a decoder that also takes
 * those, and ignores the unused bits of a part's last character, accepts
 * other texts as the same token, which matters to anyone telling tokens apart
 * by their text, eg, to revoke one.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>

#define CL(_s)	"{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":1," _s "}"
#define LIVE	"\"exp\":9999999999"
#define DEAD	"\"exp\":100"

/* 300 chars, so lejp delivers it in more than one chunk */
#define LONG50	"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN"
#define LONG300	LONG50 LONG50 LONG50 LONG50 LONG50 LONG50

enum {
	SUB_NONE,	/* the caller doesn't ask for the subject */
	SUB_ASK,	/* into a 32-byte buffer */
};

static const struct jwt_case {
	const char	*what;
	const char	*claims;
	int		refuse;
	int		ask_sub;
	const char	*sub;	/* what the subject must come back as */
	const char	*csrf;	/* csrf the caller requires, if any */
	const char	*iss;	/* iss the caller requires, if not "me" */
} cases[] = {
	{ .what = "live token", .claims = CL(LIVE) },
	{ .what = "expired token", .claims = CL(DEAD), .refuse = 1 },

	/* only members of the claims object itself are claims */

	{ .what = "expired, live exp nested ahead of it",
	  .claims = CL("\"x\":{\"exp\":9999999999}," DEAD), .refuse = 1 },
	{ .what = "live, expired exp nested ahead of it",
	  .claims = CL("\"x\":{\"exp\":100}," LIVE) },
	{ .what = "live, expired exp in a nested array ahead of it",
	  .claims = CL("\"x\":[{\"exp\":100}]," LIVE) },
	{ .what = "wrong aud, ours nested ahead of it",
	  .claims = "{\"x\":{\"aud\":\"you\"},\"iss\":\"me\","
		    "\"aud\":\"other\",\"nbf\":1," LIVE "}", .refuse = 1 },
	{ .what = "wrong iss, ours nested ahead of it",
	  .claims = "{\"x\":{\"iss\":\"me\"},\"iss\":\"other\","
		    "\"aud\":\"you\",\"nbf\":1," LIVE "}", .refuse = 1 },
	{ .what = "no nbf, but one nested",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"x\":{\"nbf\":1},"
		    LIVE "}", .refuse = 1 },
	{ .what = "claims only inside an array",
	  .claims = "[" CL(LIVE) "]", .refuse = 1 },
	{ .what = "expired, live exp under a name ending \\\"exp",
	  .claims = CL("\"\\\"exp\":9999999999," DEAD), .refuse = 1 },
	{ .what = "expired, live exp spelled inside a string",
	  .claims = CL("\"n\":\"\\\"exp\\\":9999999999\"," DEAD),
	  .refuse = 1 },
	{ .what = "exp spelled with an escape is still exp",
	  .claims = CL("\"\\u0065xp\":9999999999") },
	{ .what = "whitespace around names and values",
	  .claims = "{ \"iss\" : \"me\" ,\t\"aud\" : \"you\" , \"nbf\" : 1 ,"
		    " \"exp\" : 9999999999 } \r\n" },

	/* a claim appears once */

	{ .what = "exp twice, live first",
	  .claims = CL(LIVE "," DEAD), .refuse = 1 },
	{ .what = "exp twice, live last",
	  .claims = CL(DEAD "," LIVE), .refuse = 1 },
	{ .what = "exp twice, once spelled with an escape",
	  .claims = CL(LIVE ",\"\\u0065xp\":100"), .refuse = 1 },
	{ .what = "iss twice, the same",
	  .claims = CL("\"iss\":\"me\"," LIVE), .refuse = 1 },
	{ .what = "aud twice",
	  .claims = CL(LIVE ",\"aud\":\"you\""), .refuse = 1 },

	/* the claims we require */

	{ .what = "no iss",
	  .claims = "{\"aud\":\"you\",\"nbf\":1," LIVE "}", .refuse = 1 },
	{ .what = "no aud",
	  .claims = "{\"iss\":\"me\",\"nbf\":1," LIVE "}", .refuse = 1 },
	{ .what = "no nbf",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\"," LIVE "}",
	  .refuse = 1 },
	{ .what = "no exp",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":1}",
	  .refuse = 1 },
	{ .what = "iss that starts with ours",
	  .claims = "{\"iss\":\"me2\",\"aud\":\"you\",\"nbf\":1," LIVE "}",
	  .refuse = 1 },
	{ .what = "iss that ours starts with",
	  .claims = "{\"iss\":\"m\",\"aud\":\"you\",\"nbf\":1," LIVE "}",
	  .refuse = 1 },
	{ .what = "empty iss",
	  .claims = "{\"iss\":\"\",\"aud\":\"you\",\"nbf\":1," LIVE "}",
	  .refuse = 1 },
	{ .what = "iss is a number",
	  .claims = "{\"iss\":1,\"aud\":\"you\",\"nbf\":1," LIVE "}",
	  .refuse = 1 },
	{ .what = "iss is an array of ours",
	  .claims = "{\"iss\":[\"me\"],\"aud\":\"you\",\"nbf\":1," LIVE "}",
	  .refuse = 1 },
	{ .what = "iss longer than a lejp chunk",
	  .claims = "{\"iss\":\"" LONG300 "\",\"aud\":\"you\",\"nbf\":1,"
		    LIVE "}", .iss = LONG300 },
	{ .what = "iss longer than a lejp chunk, last char differs",
	  .claims = "{\"iss\":\"" LONG300 "\",\"aud\":\"you\",\"nbf\":1,"
		    LIVE "}", .iss = LONG50 LONG50 LONG50 LONG50 LONG50
		    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMX",
	  .refuse = 1 },

	/* times */

	{ .what = "negative exp", .claims = CL("\"exp\":-1"), .refuse = 1 },
	{ .what = "negative nbf",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":-1," LIVE "}",
	  .refuse = 1 },
	{ .what = "nbf with an exponent",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":1e30," LIVE "}",
	  .refuse = 1 },
	{ .what = "exp with an exponent",
	  .claims = CL("\"exp\":1e30"), .refuse = 1 },
	{ .what = "nbf is a string",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":\"never\","
		    LIVE "}", .refuse = 1 },
	{ .what = "exp is a string of digits",
	  .claims = CL("\"exp\":\"9999999999\""), .refuse = 1 },
	{ .what = "exp is true", .claims = CL("\"exp\":true"), .refuse = 1 },
	{ .what = "exp is null", .claims = CL("\"exp\":null"), .refuse = 1 },
	{ .what = "exp is an array",
	  .claims = CL("\"exp\":[9999999999]"), .refuse = 1 },
	{ .what = "exp is an object",
	  .claims = CL("\"exp\":{\"exp\":9999999999}"), .refuse = 1 },
	{ .what = "exp with a fraction",
	  .claims = CL("\"exp\":9999999999.5") },
	{ .what = "nbf with a fraction",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":1.5," LIVE "}" },
	{ .what = "nbf in the far future",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":9999999998,"
		    LIVE "}", .refuse = 1 },
	{ .what = "nbf with a leading zero",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":01," LIVE "}",
	  .refuse = 1 },
	{ .what = "exp is the largest uint64",
	  .claims = CL("\"exp\":18446744073709551615") },
	{ .what = "exp is one more than fits in a uint64",
	  .claims = CL("\"exp\":18446744073709551616"), .refuse = 1 },
	{ .what = "exp has more digits than a uint64",
	  .claims = CL("\"exp\":999999999999999999999"), .refuse = 1 },

	/* aud may be an array of strings */

	{ .what = "aud array of us",
	  .claims = "{\"iss\":\"me\",\"aud\":[\"you\"],\"nbf\":1," LIVE "}" },
	{ .what = "aud array with us last",
	  .claims = "{\"iss\":\"me\",\"aud\":[\"a\",\"your\",\"you\"],"
		    "\"nbf\":1," LIVE "}" },
	{ .what = "aud array with us first",
	  .claims = "{\"iss\":\"me\",\"aud\":[\"you\",\"other\"],"
		    "\"nbf\":1," LIVE "}" },
	{ .what = "aud array without us",
	  .claims = "{\"iss\":\"me\",\"aud\":[\"other\",\"yo\"],"
		    "\"nbf\":1," LIVE "}", .refuse = 1 },
	{ .what = "empty aud array",
	  .claims = "{\"iss\":\"me\",\"aud\":[],\"nbf\":1," LIVE "}",
	  .refuse = 1 },
	{ .what = "aud array with us in a nested array",
	  .claims = "{\"iss\":\"me\",\"aud\":[[\"you\"]],\"nbf\":1,"
		    LIVE "}", .refuse = 1 },
	{ .what = "aud array with a non-string",
	  .claims = "{\"iss\":\"me\",\"aud\":[\"you\",1],\"nbf\":1,"
		    LIVE "}", .refuse = 1 },
	{ .what = "aud array with us in an object",
	  .claims = "{\"iss\":\"me\",\"aud\":[{\"aud\":\"you\"}],"
		    "\"nbf\":1," LIVE "}", .refuse = 1 },
	{ .what = "aud is an object",
	  .claims = "{\"iss\":\"me\",\"aud\":{\"aud\":\"you\"},\"nbf\":1,"
		    LIVE "}", .refuse = 1 },
	{ .what = "exp inside the aud array's leftovers",
	  .claims = "{\"iss\":\"me\",\"aud\":[\"you\"],\"nbf\":1,"
		    "\"x\":[9999999999]," DEAD "}", .refuse = 1 },

	/* the payload is one whole JSON object */

	{ .what = "payload ends after the exp digits",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":1,\"exp\":99",
	  .refuse = 1 },
	{ .what = "payload ends after a live exp",
	  .claims = "{\"iss\":\"me\",\"aud\":\"you\",\"nbf\":1," LIVE,
	  .refuse = 1 },
	{ .what = "junk after the claims",
	  .claims = CL(LIVE) "x", .refuse = 1 },
	{ .what = "a second object after the claims",
	  .claims = CL(DEAD) CL(LIVE), .refuse = 1 },
	{ .what = "empty payload", .claims = "", .refuse = 1 },
	{ .what = "empty object", .claims = "{}", .refuse = 1 },
	{ .what = "not JSON", .claims = "\"iss\":\"me\"", .refuse = 1 },

	/* the subject */

	{ .what = "subject", .claims = CL(LIVE ",\"sub\":\"alice\""),
	  .ask_sub = SUB_ASK, .sub = "alice" },
	{ .what = "subject, an actor's nested ahead of it",
	  .claims = CL(LIVE ",\"act\":{\"sub\":\"service-a\"},"
		       "\"sub\":\"alice\""),
	  .ask_sub = SUB_ASK, .sub = "alice" },
	{ .what = "subject only nested",
	  .claims = CL(LIVE ",\"act\":{\"sub\":\"service-a\"}"),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "subject with escapes comes back decoded",
	  .claims = CL(LIVE ",\"sub\":\"a\\\"b\\\\c\\u0041\""),
	  .ask_sub = SUB_ASK, .sub = "a\"b\\cA" },
	{ .what = "subject that exactly fits",
	  .claims = CL(LIVE ",\"sub\":\"0123456789abcdefghijklmnopqrstu\""),
	  .ask_sub = SUB_ASK, .sub = "0123456789abcdefghijklmnopqrstu" },
	{ .what = "subject one too long is not truncated",
	  .claims = CL(LIVE ",\"sub\":\"0123456789abcdefghijklmnopqrstuv\""),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "subject longer than a lejp chunk",
	  .claims = CL(LIVE ",\"sub\":\"" LONG300 "\""),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "empty subject", .claims = CL(LIVE ",\"sub\":\"\""),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "no subject", .claims = CL(LIVE),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "subject is a number", .claims = CL(LIVE ",\"sub\":1"),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "subject twice",
	  .claims = CL("\"sub\":\"alice\"," LIVE ",\"sub\":\"bob\""),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "subject ok, then the token is refused",
	  .claims = CL("\"sub\":\"alice\"," DEAD),
	  .ask_sub = SUB_ASK, .refuse = 1 },
	{ .what = "a subject nobody asked for is not judged",
	  .claims = CL(LIVE ",\"sub\":1,\"sub\":{}") },

	/* csrf */

	{ .what = "csrf", .claims = CL(LIVE ",\"csrf\":\"0123456789abcdef\""),
	  .csrf = "0123456789abcdef" },
	{ .what = "csrf differs",
	  .claims = CL(LIVE ",\"csrf\":\"0123456789abcdee\""),
	  .csrf = "0123456789abcdef", .refuse = 1 },
	{ .what = "csrf missing", .claims = CL(LIVE),
	  .csrf = "0123456789abcdef", .refuse = 1 },
	{ .what = "csrf wrong, ours nested ahead of it",
	  .claims = CL(LIVE ",\"ext\":{\"csrf\":\"0123456789abcdef\"},"
		       "\"csrf\":\"x\""),
	  .csrf = "0123456789abcdef", .refuse = 1 },
	{ .what = "a csrf nobody asked for is not judged",
	  .claims = CL(LIVE ",\"csrf\":1") },
};

/* what a 64-bit exp comes back as where unsigned long may be 32-bit */

static unsigned long
exp_as_ul(unsigned long long exp)
{
	unsigned long ul = (unsigned long)exp;

	return (unsigned long long)ul == exp ? ul : ~0ul;
}

static int
jwt_case(const struct jwt_case *c)
{
	unsigned long exp = 1;
	size_t len = strlen(c->claims);
	char sub[32], *in;
	int r;

	/*
	 * An exactly-sized copy without the NUL: malloc(0) may be NULL,
	 * and "in" must not be for the empty payload
	 */

	in = malloc(len ? len : 1);
	if (!in)
		return 1;
	memcpy(in, c->claims, len);

	memset(sub, 'x', sizeof(sub));

	r = lws_jwt_token_sanity(in, len, c->iss ? c->iss : "me", "you",
				 c->csrf, c->ask_sub ? sub : NULL,
				 c->ask_sub ? sizeof(sub) : 0, &exp);
	free(in);

	if (!!r != c->refuse) {
		lwsl_err("%s: '%s': %s, should be %s\n", __func__, c->what,
			 r ? "refused" : "accepted",
			 c->refuse ? "refused" : "accepted");
		return 1;
	}

	if (!c->ask_sub)
		return 0;

	if (r && sub[0]) {
		lwsl_err("%s: '%s': refused, but left a subject\n", __func__,
			 c->what);
		return 1;
	}

	if (!r && (!memchr(sub, '\0', sizeof(sub)) || strcmp(sub, c->sub))) {
		lwsl_err("%s: '%s': subject is not '%s'\n", __func__, c->what,
			 c->sub);
		return 1;
	}

	return 0;
}

/*
 * The whole path a token takes: signed, its signature checked, then its claims
 * judged from what the signature check handed back
 */

static int
jwt_signed(struct lws_context *context, struct lws_jwk *jwk,
	   const char *claims, int refuse, unsigned long long want_exp)
{
	char jwt[1024], temp[2048], out[1024], sub[32];
	size_t jl = sizeof(jwt), ol = sizeof(out);
	unsigned long exp = 0;
	int r;

	if (lws_jwt_sign_compact(context, jwk, "HS256", jwt, &jl, temp,
				 sizeof(temp), "%s", claims) ||
	    lws_jwt_signed_validate(context, jwk, "HS256", jwt, jl, temp,
				    sizeof(temp), out, &ol)) {
		lwsl_err("%s: signing or validating failed\n", __func__);
		return 1;
	}

	r = lws_jwt_token_sanity(out, ol, "me", "you", NULL, sub, sizeof(sub),
				 &exp);
	if (!!r != refuse) {
		lwsl_err("%s: %s, should be %s: %s\n", __func__,
			 r ? "refused" : "accepted",
			 refuse ? "refused" : "accepted", claims);
		return 1;
	}

	if (!r && (strcmp(sub, "alice") || exp != exp_as_ul(want_exp))) {
		lwsl_err("%s: sub '%s', exp %lu: %s\n", __func__, sub, exp,
			 claims);
		return 1;
	}

	return 0;
}

/* nonzero if the JWT's signature validates */

static int
jwt_validates(struct lws_context *context, struct lws_jwk *jwk,
	      const char *jwt, size_t len)
{
	char temp[2048], out[1024];
	size_t ol = sizeof(out);

	return !lws_jwt_signed_validate(context, jwk, "HS256", jwt, len, temp,
					sizeof(temp), out, &ol);
}

static int
jwt_one_spelling(struct lws_context *context, struct lws_jwk *jwk)
{
	static const char b64url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				     "abcdefghijklmnopqrstuvwxyz0123456789-_";
	char jwt[512], alt[600], temp[2048], *dot1, *dot2;
	size_t jl = sizeof(jwt), n, al;
	int fail = 0, also = 0;

	if (lws_jwt_sign_compact(context, jwk, "HS256", jwt, &jl, temp,
				 sizeof(temp), "%s", CL(LIVE))) {
		lwsl_err("%s: signing failed\n", __func__);
		return 1;
	}
	jwt[jl] = '\0';

	dot1 = strchr(jwt, '.');
	dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
	if (!dot2 || !jwt_validates(context, jwk, jwt, jl)) {
		lwsl_err("%s: the token as signed doesn't validate\n", __func__);
		return 1;
	}

	/*
	 * An HS256 signature is 32 bytes, 43 characters: the last one carries
	 * 4 bits of it and 2 unused ones, so 3 other characters decode to the
	 * same signature unless the unused bits are checked
	 */

	for (n = 0; n < sizeof(b64url) - 1; n++) {
		memcpy(alt, jwt, jl + 1);
		if (alt[jl - 1] == b64url[n])
			continue;
		alt[jl - 1] = b64url[n];
		also += jwt_validates(context, jwk, alt, jl);
	}
	if (also) {
		lwsl_err("%s: %d other last characters validate\n", __func__,
			 also);
		fail = 1;
	}

#define JWT_ALT_REFUSED(_what, ...) \
	al = (size_t)lws_snprintf(alt, sizeof(alt), __VA_ARGS__); \
	if (jwt_validates(context, jwk, alt, al)) { \
		lwsl_err("%s: validates with %s\n", __func__, _what); \
		fail = 1; \
	}

	JWT_ALT_REFUSED("'=' after the signature", "%s=", jwt);
	JWT_ALT_REFUSED("a space after the signature", "%s ", jwt);
	JWT_ALT_REFUSED("a newline after the signature", "%s\n", jwt);
	JWT_ALT_REFUSED("a space inside the signature", "%.*s %s",
			(int)jl - 5, jwt, jwt + jl - 5);
	JWT_ALT_REFUSED("a space after the header", "%.*s %s",
			(int)(dot1 - jwt), jwt, dot1);
	JWT_ALT_REFUSED("'=' after the payload", "%.*s=%s",
			(int)(dot2 - jwt), jwt, dot2);

	/* the signature spelled in the original base64 alphabet */

	memcpy(alt, jwt, jl + 1);
	for (n = (size_t)(dot2 - jwt); n < jl; n++) {
		if (alt[n] == '-')
			alt[n] = '+';
		if (alt[n] == '_')
			alt[n] = '/';
	}
	if (strcmp(alt, jwt) && jwt_validates(context, jwk, alt, jl)) {
		lwsl_err("%s: validates with + and / in the signature\n",
			 __func__);
		fail = 1;
	}

	return fail;
}

int
test_jwt(struct lws_context *context)
{
	static const char k[] = "{\"kty\":\"oct\",\"alg\":\"HS256\","
		"\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"}";
	unsigned long long now = (unsigned long long)lws_now_secs();
	struct lws_jwk jwk;
	char claims[256];
	int fail = 0;
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(cases); n++)
		fail |= jwt_case(&cases[n]);

	/* bad arguments refuse, rather than crash or check nothing */

	if (!lws_jwt_token_sanity(CL(LIVE), strlen(CL(LIVE)), NULL, "you",
				  NULL, NULL, 0, NULL) ||
	    !lws_jwt_token_sanity(CL(LIVE), strlen(CL(LIVE)), "me", NULL,
				  NULL, NULL, 0, NULL) ||
	    !lws_jwt_token_sanity(CL(LIVE ",\"sub\":\"alice\""),
				  strlen(CL(LIVE ",\"sub\":\"alice\"")), "me",
				  "you", NULL, claims, 0, NULL) ||
	    lws_jwt_token_sanity(CL(LIVE), strlen(CL(LIVE)), "me", "you",
				 NULL, NULL, 0, NULL)) {
		lwsl_err("%s: bad argument handling\n", __func__);
		fail = 1;
	}

	memset(&jwk, 0, sizeof(jwk));
	if (lws_jwk_import(&jwk, NULL, NULL, k, strlen(k))) {
		lwsl_err("%s: key import failed\n", __func__);
		return 1;
	}

	/* a token good for another minute, and one that ran out a minute ago */

	lws_snprintf(claims, sizeof(claims), "{\"iss\":\"me\",\"aud\":\"you\","
		     "\"sub\":\"alice\",\"nbf\":%llu,\"exp\":%llu}", now - 60,
		     now + 60);
	fail |= jwt_signed(context, &jwk, claims, 0, now + 60);

	lws_snprintf(claims, sizeof(claims), "{\"iss\":\"me\",\"aud\":\"you\","
		     "\"sub\":\"alice\",\"nbf\":%llu,\"exp\":%llu}", now - 120,
		     now - 60);
	fail |= jwt_signed(context, &jwk, claims, 1, 0);

	/* not valid for another minute */

	lws_snprintf(claims, sizeof(claims), "{\"iss\":\"me\",\"aud\":\"you\","
		     "\"sub\":\"alice\",\"nbf\":%llu,\"exp\":%llu}", now + 60,
		     now + 120);
	fail |= jwt_signed(context, &jwk, claims, 1, 0);

	/* a fraction of a second can only shorten the token's life */

	lws_snprintf(claims, sizeof(claims), "{\"iss\":\"me\",\"aud\":\"you\","
		     "\"sub\":\"alice\",\"nbf\":%llu.25,\"exp\":%llu.75}",
		     now - 60, now + 60);
	fail |= jwt_signed(context, &jwk, claims, 0, now + 60);

	/* the report's own example: expired, with a live exp nested first */

	fail |= jwt_signed(context, &jwk, "{\"iss\":\"me\",\"aud\":\"you\","
			   "\"sub\":\"alice\",\"nbf\":1,"
			   "\"x\":{\"exp\":9999999999},\"exp\":100}", 1, 0);

	fail |= jwt_one_spelling(context, &jwk);

	lws_jwk_destroy(&jwk);

	if (fail)
		return 1;

	lwsl_notice("%s: selftest OK\n", __func__);

	return 0;
}
