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

	if (fails) {
		lwsl_err("Failed %d base32 tests\n", fails);
		return 1;
	}

	lwsl_user("Passed all base32 tests\n");
	return 0;
}
