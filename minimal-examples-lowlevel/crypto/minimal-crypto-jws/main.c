/*
 * lws-crypto-jws
 *
 * Written in 2010-2020 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>

enum {
	LWS_SW_A,
	LWS_SW_D,
	LWS_SW_F,
	LWS_SW_K,
	LWS_SW_S,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_A]	= { "-a",              "-k is a JWK Set: sign with every key in it, or require every key's signature, in general JSON format" },
	[LWS_SW_D]	= { "-d",              "Debug logs (e.g. -d 15)" },
	[LWS_SW_F]	= { "-f",              "Output JWS in flattened format" },
	[LWS_SW_K]	= { "-k",              "Path to the JWK key file" },
	[LWS_SW_S]	= { "-s",              "Sign plaintext from stdin using provided algorithm (e.g. RS256)" },
	[LWS_SW_HELP]	= { "--help",		"Show this help information (-h, --help)" },
};

#include <sys/types.h>
#include <fcntl.h>

#define MAX_SIZE (4 * 1024 * 1024)
static char temp[MAX_SIZE], compact[MAX_SIZE];

/* read fd until EOF, or max bytes */

static int
read_all(int fd, char *buf, size_t max)
{
	size_t used = 0;
	int n;

	while (used < max) {
		n = (int)read(fd, buf + used,
#if defined(WIN32)
			 (unsigned int)
#endif
			 (max - used));
		if (n < 0)
			return -1;
		if (!n)
			return (int)used;
		used += (size_t)n;
	}

	return -1; /* too big */
}

/*
 * -a: the JWS is in general JSON format, with one signature for each key of
 * the JWK Set at -k, eg, one ES512 and one ML-DSA-87 key: each key's own
 * "alg" and "kid" say how it signs and which signature is its
 */

static int
all_keys(struct lws_context *context, const char *keyfile, int sign)
{
	struct lws_jwk keys[LWS_JWS_MAX_SIGS];
	int fd, n, kc, r = 1;
	size_t ol = sizeof(compact);

	fd = lws_open(keyfile, LWS_O_RDONLY);
	if (fd < 0) {
		lwsl_err("%s: can't open %s\n", __func__, keyfile);
		return 1;
	}
	n = read_all(fd, temp, sizeof(temp));
	close(fd);
	if (n <= 0) {
		lwsl_err("%s: can't read %s\n", __func__, keyfile);
		return 1;
	}

	kc = lws_jwk_import_set(keys, LWS_ARRAY_SIZE(keys), temp, (size_t)n);
	lws_explicit_bzero(temp, (size_t)n); /* it may hold private keys */
	if (kc < 0) {
		lwsl_err("%s: %s is not a usable JWK Set\n", __func__, keyfile);
		return 1;
	}

	n = read_all(0, temp, sizeof(temp));
	if (n <= 0) {
		lwsl_err("Problem reading from stdin\n");
		goto bail;
	}

	if (sign) {
		if (lws_jws_sign_json_all(context, keys, kc, temp, (size_t)n,
					  compact, &ol)) {
			lwsl_err("%s: signing failed\n", __func__);
			goto bail;
		}
	} else {
		if (lws_jws_sig_confirm_json_all(context, keys, kc, temp,
						 (size_t)n, compact, &ol)) {
			lwsl_notice("%s: not validly signed by every key\n",
				    __func__);
			goto bail;
		}
		lwsl_notice("VALID\n");
	}

	if (write(1, compact,
#if defined(WIN32)
			(unsigned int)
#endif
			ol) < 0) {
		lwsl_err("Write stdout failed\n");
		goto bail;
	}

	r = 0;

bail:
	while (kc)
		lws_jwk_destroy(&keys[--kc]);

	return r;
}

int main(int argc, const char **argv)
{
	int n, sign = 0, result = 1;
	char *in;
	struct lws_context_creation_info info;
	const struct lws_jws_map *pm;
	struct lws_jws_map map;
	int temp_len = sizeof(temp);
	struct lws_context *context;
	struct lws_jose jose;
	struct lws_jwk jwk;
	struct lws_jws jws;
	const char *p;
	(void)switches;

	if ((argc == 1) || lws_cmdline_option(argc, argv, "-h") || lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches, LWS_ARRAY_SIZE(switches));
		return 0;
	}



	lwsl_user("LWS JWS example tool\n");

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
#if defined(LWS_WITH_NETWORK)
	info.port = CONTEXT_PORT_NO_LISTEN;
#endif
	info.options = 0;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_A].sw)) {
		p = lws_cmdline_option(argc, argv, switches[LWS_SW_K].sw);
		if (!p) {
			lwsl_err("-k <jwk set file> is required\n");
			result = 1;
		} else
			result = all_keys(context, p, !!lws_cmdline_option(argc,
						argv, switches[LWS_SW_S].sw));

		lws_context_destroy(context);

		return result;
	}

	lws_jose_init(&jose);
	lws_jws_init(&jws, &jwk, context);

	/* if signing, set the ciphers */

	if ((p = lws_cmdline_option(argc, argv, switches[LWS_SW_S].sw))) {

		if (lws_gencrypto_jws_alg_to_definition(p, &jose.alg)) {
			lwsl_err("format: -s \"<jws cipher alg>\", eg, "
				 "-e \"RS256\"\n");

			return 1;
		}

		/* create JOSE header, also needed for output */

		if (lws_jws_alloc_element(&jws.map, LJWS_JOSE,
				      lws_concat_temp(temp, temp_len),
				      &temp_len, strlen(p) + 10, 0)) {
			lwsl_err("%s: temp space too small\n", __func__);
			return 1;
		}

		jws.map.len[LJWS_JOSE] = (uint32_t)
				lws_snprintf((char *)jws.map.buf[LJWS_JOSE],
					     (unsigned int)temp_len, "{\"alg\":\"%s\"}", p);
		sign = 1;
	}

	in = lws_concat_temp(temp, temp_len);
	n = (int)read(0, in, (unsigned int)temp_len);
	if (n < 0) {
		lwsl_err("Problem reading from stdin\n");
		return 1;
	}
	temp_len -= n;

	/* grab the key */

	if ((p = lws_cmdline_option(argc, argv, switches[LWS_SW_K].sw))) {
		if (lws_jwk_load(&jwk, p, NULL, NULL)) {
			lwsl_err("%s: problem loading JWK %s\n", __func__, p);

			return 1;
		}
	} else {
		lwsl_err("-k <jwk file> is required\n");

		return 1;
	}
	if (sign) {

		/* add the plaintext from stdin to the map and a b64 version */

		jws.map.buf[LJWS_PYLD] = in;
		jws.map.len[LJWS_PYLD] = (unsigned int)n;

		if (lws_jws_encode_b64_element(&jws.map_b64, LJWS_PYLD,
					       lws_concat_temp(temp, temp_len),
					       &temp_len, jws.map.buf[LJWS_PYLD],
					       jws.map.len[LJWS_PYLD]))
			goto bail1;

		/* add the b64 JOSE header to the b64 map */

		if (lws_jws_encode_b64_element(&jws.map_b64, LJWS_JOSE,
					       lws_concat_temp(temp, temp_len),
					       &temp_len, jws.map.buf[LJWS_JOSE],
					       jws.map.len[LJWS_JOSE]))
			goto bail1;

		/*
		 * prepare the space for the b64 signature in the map: the
		 * longest is ML-DSA-87's, much longer than an RSA key's
		 */

		if (lws_jws_alloc_element(&jws.map_b64, LJWS_SIG,
				      lws_concat_temp(temp, temp_len),
				      &temp_len, (unsigned int)lws_base64_size(
					 LWS_GENMLDSA_MAX_SIG_LEN), 0)) {
			lwsl_err("%s: temp space too small\n", __func__);
			goto bail1;
		}

	

		/* sign the plaintext */

		n = lws_jws_sign_from_b64(&jose, &jws,
					  (char *)jws.map_b64.buf[LJWS_SIG],
					  jws.map_b64.len[LJWS_SIG]);
		if (n < 0) {
			lwsl_err("%s: failed signing test packet\n", __func__);
			goto bail1;
		}
		/* set the actual b64 signature size */
		jws.map_b64.len[LJWS_SIG] = (uint32_t)n;

		if (lws_cmdline_option(argc, argv, switches[LWS_SW_F].sw))
			/* create the flattened representation */
			n = lws_jws_write_flattened_json(&jws, compact, sizeof(compact));
		else
			/* create the compact JWS representation */
			n = lws_jws_write_compact(&jws, compact, sizeof(compact));
		if (n < 0) {
			lwsl_notice("%s: write_compact failed\n", __func__);
			goto bail1;
		}

		/* dump the compact JWS representation on stdout */

		if (write(1, compact,
#if defined(WIN32)
				(unsigned int)
#endif
				strlen(compact))  < 0) {
			lwsl_err("Write stdout failed\n");
			goto bail1;
		}

	} else {
		/* perform the verify directly on the compact representation */

		if (lws_cmdline_option(argc, argv, switches[LWS_SW_F].sw)) {
			if (lws_jws_sig_confirm_json(in, (unsigned int)n, &jws, &jwk, context,
					lws_concat_temp(temp, temp_len),
					&temp_len) < 0) {
				lwsl_notice("%s: confirm rsa sig failed\n",
					    __func__);
				lwsl_hexdump_notice(jws.map.buf[LJWS_JOSE], jws.map.len[LJWS_JOSE]);
				lwsl_hexdump_notice(jws.map.buf[LJWS_PYLD], jws.map.len[LJWS_PYLD]);
				lwsl_hexdump_notice(jws.map.buf[LJWS_SIG], jws.map.len[LJWS_SIG]);

				lwsl_hexdump_notice(jws.map_b64.buf[LJWS_JOSE], jws.map_b64.len[LJWS_JOSE]);
				lwsl_hexdump_notice(jws.map_b64.buf[LJWS_PYLD], jws.map_b64.len[LJWS_PYLD]);
				lwsl_hexdump_notice(jws.map_b64.buf[LJWS_SIG], jws.map_b64.len[LJWS_SIG]);
				goto bail1;
			}
		} else {
			/*
			 * A compact JWS is base64url and dots, nothing else:
			 * the newline that an editor or echo left after it is
			 * not part of it
			 */
			while (n > 0 && (in[n - 1] == '\n' ||
					 in[n - 1] == '\r' ||
					 in[n - 1] == ' ' || in[n - 1] == '\t'))
				n--;

			if (lws_jws_sig_confirm_compact_b64(in, (size_t)n,
					&map, &jwk, context,
					lws_concat_temp(temp, temp_len),
					&temp_len) < 0) {
				lwsl_notice("%s: confirm rsa sig failed\n",
					    __func__);
				goto bail1;
			}
		}

		lwsl_notice("VALID\n");

		/*
		 * dump the verifed plaintext and return 0: the compact check
		 * decoded it into map, the JSON one into the jws
		 */

		pm = lws_cmdline_option(argc, argv, switches[LWS_SW_F].sw) ?
							&jws.map : &map;

		if (write(1, pm->buf[LJWS_PYLD],
#if defined(WIN32)
				(unsigned int)
#endif
				pm->len[LJWS_PYLD]) < 0) {
			lwsl_err("Write stdout failed\n");
			goto bail1;
		}
	}

	result = 0;

bail1:
	lws_jws_destroy(&jws);
	lws_jwk_destroy(&jwk);

	lws_context_destroy(context);

	return result;
}
