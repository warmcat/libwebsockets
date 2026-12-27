/*
 * lws-api-test-base32
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdio.h>

struct tests {
	const char *plain;
	const char *enc;
};

/*
 * lws_b64_decode_string_len_url_strict() gives each byte string one spelling:
 * what must decode, to what, and what must not although the general decoder
 * takes it
 */

static const struct {
	const char	*enc;
	const char	*plain;	/* NULL: must be refused */
	int		out_size; /* 0: plenty */
} b64url_strict[] = {
	{ .enc = "YQ",		.plain = "a" },
	{ .enc = "YWI",		.plain = "ab" },
	{ .enc = "YWJj",	.plain = "abc" },
	{ .enc = "YWJjZA",	.plain = "abcd" },
	{ .enc = "_-8",		.plain = "\xff\xef" },
	{ .enc = "YWJj",	.plain = "abc", .out_size = 4 },
	{ .enc = "YWJj",	.out_size = 3 },	/* no room for the NUL */
	{ .enc = "" },
	{ .enc = "Y" },				/* 6 bits is no byte */
	{ .enc = "YWJjZ" },
	{ .enc = "YQ==" },			/* padding */
	{ .enc = "YWI=" },
	{ .enc = "YR" },			/* 4 unused bits not zero */
	{ .enc = "YWJ" },			/* 2 unused bits not zero */
	{ .enc = "/+8" },			/* the original alphabet */
	{ .enc = "YW Jj" },			/* whitespace */
	{ .enc = "YWJj\n" },
	{ .enc = "YWJj." },
	{ .enc = "YW\xc3\xa9" },		/* not ascii */
};

static const struct tests tests[] = {
	{ "any carnal pleasure.", "MFXHSIDDMFZG4YLMEBYGYZLBON2XEZJO" },
	{ "any carnal pleasure",  "MFXHSIDDMFZG4YLMEBYGYZLBON2XEZI=" },
	{ "any carnal pleasur",   "MFXHSIDDMFZG4YLMEBYGYZLBON2XE===" },
	{ "Surprise!",            "KN2XE4DSNFZWKII=" },
	{ "1",                    "GE======" },
	{ "",                     "" }
};

int main(int argc, const char **argv)
{
	int n, m, fails = 0;
	char enc[64], dec[64];


	lwsl_user("LWS API selftest: base32\n");

	for (n = 0; n < (int)LWS_ARRAY_SIZE(tests); n++) {
		int e_len = (int)strlen(tests[n].plain);

		/* test encoding */
		memset(enc, 0, sizeof(enc));
		m = lws_b32_encode_string(tests[n].plain, e_len, enc, sizeof(enc));
		if (m != (int)strlen(tests[n].enc) || strcmp(enc, tests[n].enc)) {
			lwsl_err("%s: encode test %d failed (expected '%s', got '%s', len %d)\n",
				__func__, n, tests[n].enc, enc, m);
			fails++;
		}

		/* test decoding */
		memset(dec, 0, sizeof(dec));
		m = lws_b32_decode_string_len(enc, (int)strlen(enc), dec, sizeof(dec));
		if (m != e_len || strcmp(dec, tests[n].plain)) {
			lwsl_err("%s: decode test %d failed (expected '%s', got '%s', len %d)\n",
				__func__, n, tests[n].plain, dec, m);
			fails++;
		}
	}

	/* Negative in_len / non-positive out_size must be rejected */
	if (lws_b32_encode_string("abc", -1, enc, sizeof(enc)) != -1 ||
	    lws_b32_encode_string("abc", 3, enc, 0) != -1 ||
	    lws_b32_encode_string("abc", 3, enc, -1) != -1 ||
	    lws_b64_encode_string("abc", -1, enc, sizeof(enc)) != -1 ||
	    lws_b64_encode_string("abc", 3, enc, 0) != -1 ||
	    lws_b64_encode_string("abc", 3, enc, -1) != -1) {
		lwsl_err("%s: negative/zero encode bounds test failed\n", __func__);
		fails++;
	}

	/* Mid-stream and leading '=' padding must be rejected */
	if (lws_b32_decode_string_len("==GE====", 8, dec, sizeof(dec)) != -1 ||
	    lws_b32_decode_string_len("GE======GE======", 16, dec, sizeof(dec)) != -1) {
		lwsl_err("%s: misplaced base32 padding test failed\n", __func__);
		fails++;
	}

	/* Padding-only base64 input must not underflow state.done */
	{
		struct lws_b64state st;
		size_t il = 4, ol = sizeof(dec);
		lws_b64_decode_state_init(&st);
		if (lws_b64_decode_stateful(&st, "====", &il, (uint8_t *)dec, &ol, 1) < 0 ||
		    st.done != 0 || ol != 0) {
			lwsl_err("%s: base64 padding-only done underflow test failed\n", __func__);
			fails++;
		}
	}

	for (n = 0; n < (int)LWS_ARRAY_SIZE(b64url_strict); n++) {
		const char *e = b64url_strict[n].enc, *pl = b64url_strict[n].plain;
		int os = b64url_strict[n].out_size;

		memset(dec, 'x', sizeof(dec));
		m = lws_b64_decode_string_len_url_strict(e, (int)strlen(e), dec,
						os ? os : (int)sizeof(dec));
		if (pl ? (m != (int)strlen(pl) || memcmp(dec, pl, (size_t)m + 1)) :
			 m != -1) {
			lwsl_err("%s: strict base64url '%s': %d\n", __func__,
				 e, m);
			fails++;
		}

		/* in place, as the JOSE code may use it */

		lws_strncpy(dec, e, sizeof(dec));
		m = lws_b64_decode_string_len_url_strict(dec, (int)strlen(e),
						dec, os ? os : (int)sizeof(dec));
		if (pl ? (m != (int)strlen(pl) || memcmp(dec, pl, (size_t)m + 1)) :
			 m != -1) {
			lwsl_err("%s: strict base64url '%s' in place: %d\n",
				 __func__, e, m);
			fails++;
		}
	}

	/* a length that isn't there is refused */

	if (lws_b64_decode_string_len_url_strict("YWJj", -1, dec, sizeof(dec)) != -1 ||
	    lws_b64_decode_string_len_url_strict("YWJj", 4, dec, 0) != -1 ||
	    lws_b64_decode_string_len_url_strict("YWJj", 4, dec, -1) != -1) {
		lwsl_err("%s: strict base64url bounds test failed\n", __func__);
		fails++;
	}

	if (fails) {
		lwsl_err("Failed %d base32 tests\n", fails);
		return 1;
	}

	lwsl_user("Passed all base32 tests\n");
	return 0;
}
