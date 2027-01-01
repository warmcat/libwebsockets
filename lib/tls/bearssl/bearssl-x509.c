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
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#include "private-lib-core.h"
#include "private-lib-tls-bearssl.h"

/*
 * BearSSL's prng generate() slot is void, so a failure of the platform
 * entropy source cannot be reported to BearSSL... instead we latch it in our
 * own ctx and every user of the prng in here checks it afterwards and fails
 * the whole operation, so we can never emit key material, an OAEP seed or a
 * PSS salt derived from a failed (ie, zeroed) read
 */

static void
lws_br_prng_init(const br_prng_class **ctx, const void *params, const void *seed, size_t seed_len)
{
	/* lws entropy pool doesn't need init here */
}

static void
lws_br_prng_generate(const br_prng_class **ctx, void *out, size_t len)
{
	struct lws_br_prng_ctx *lctx = (struct lws_br_prng_ctx *)ctx;

	if (lws_get_random(lctx->context, out, len) != len) {
		lwsl_err("%s: entropy source failed for %u bytes\n", __func__,
			 (unsigned int)len);
		lws_explicit_bzero(out, len);
		lctx->failed = 1;
	}
}

static void
lws_br_prng_update(const br_prng_class **ctx, const void *seed, size_t seed_len)
{
	/* no-op */
}

static const br_prng_class lws_br_prng_vtable = {
	sizeof(struct lws_br_prng_ctx),
	lws_br_prng_init,
	lws_br_prng_generate,
	lws_br_prng_update
};

/* prepare a prng ctx for handing to BearSSL */

void
lws_br_prng_ctx_init(struct lws_br_prng_ctx *prng, struct lws_context *context)
{
	prng->vtable = &lws_br_prng_vtable;
	prng->context = context;
	prng->failed = 0;
}


int lws_x509_create(struct lws_x509_cert **x509) {
	*x509 = lws_zalloc(sizeof(**x509), "x509_create");
	return !(*x509);
}

void lws_x509_destroy(struct lws_x509_cert **x509) {
	if (!*x509)
		return;
	if ((*x509)->der)
		lws_free((*x509)->der);
	lws_free(*x509);
	*x509 = NULL;
}

int lws_x509_parse_from_pem(struct lws_x509_cert *x509, const void *pem, size_t len) {
	lws_filepos_t amount;
	br_x509_decoder_context dc;
	/* lws_tls_alloc_pem_to_der_file handles the base64/PEM decoding for us */
	if (!lws_tls_alloc_pem_to_der_file(NULL, NULL, pem, len, &x509->der, &amount)) {
		x509->der_len = (size_t)amount;
		br_x509_decoder_init(&dc, NULL, NULL);
		br_x509_decoder_push(&dc, x509->der, x509->der_len);
		if (br_x509_decoder_last_error(&dc) != 0) {
			lws_free(x509->der);
			x509->der = NULL;
			return -1;
		}
		return 0;
	}
	return -1;
}

/* Secure ASN.1 TLV parser. Returns 0 on success, -1 on bounds error/invalid */
static int
lws_asn1_get_tlv(const uint8_t **p, const uint8_t *end, int *tag, size_t *len)
{
	if (*p >= end) return -1;
	*tag = *(*p)++;
	if (*p >= end) return -1;
	size_t l = *(*p)++;
	if (l & 0x80) {
		int bytes = l & 0x7F;
		if (bytes == 0 || bytes > 4 || *p + bytes > end) return -1;
		l = 0;
		while (bytes--)
			l = (l << 8) | *(*p)++;
	}
	if (*p + l > end || *p + l < *p) return -1; /* Overflow check */
	*len = l;
	return 0;
}

/*
 * Render an X.501 Name SEQUENCE as "C=US,O=Let's Encrypt,CN=R11", the same
 * shape gnutls produces, so consumers see one format from either backend.
 * Multi-valued RDNs are joined with '+', unknown attribute types are shown
 * as dotted OIDs, and RFC 4514 special characters in values are escaped.
 *
 * With get_cn set, only the value of the (last) CN attribute is returned.
 *
 * Returns 0 with buf->ns.name / len filled, -1 on malformed input or if
 * the caller's buffer is too small.
 */
static const struct {
	const char *oid;
	size_t oid_len;
	const char *name;
} lws_x501_attr_names[] = {
	{ "\x55\x04\x03", 3, "CN" },
	{ "\x55\x04\x06", 3, "C" },
	{ "\x55\x04\x07", 3, "L" },
	{ "\x55\x04\x08", 3, "ST" },
	{ "\x55\x04\x0a", 3, "O" },
	{ "\x55\x04\x0b", 3, "OU" },
	{ "\x55\x04\x05", 3, "serialNumber" },
	{ "\x55\x04\x0c", 3, "title" },
	{ "\x55\x04\x2a", 3, "GN" },
	{ "\x55\x04\x04", 3, "SN" },
	{ "\x55\x04\x09", 3, "street" },
	{ "\x55\x04\x11", 3, "postalCode" },
	{ "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01", 9, "emailAddress" },
	{ "\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19", 10, "DC" },
	{ "\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01", 10, "UID" },
};

static int
lws_x509_dn_put(char *out, size_t max, size_t *pos, const char *str, size_t n)
{
	if (*pos + n >= max)
		return -1;
	memcpy(out + *pos, str, n);
	*pos += n;
	return 0;
}

static int
lws_x509_dn_put_oid(char *out, size_t max, size_t *pos, const uint8_t *oid,
		    size_t oid_len)
{
	char tmp[16];
	size_t i;
	unsigned int v = 0;
	int first = 1, n;

	for (i = 0; i < oid_len; i++) {
		v = (v << 7) | (oid[i] & 0x7f);
		if (oid[i] & 0x80)
			continue;
		if (first) {
			n = lws_snprintf(tmp, sizeof(tmp), "%u.%u", v / 40 > 2 ? 2 : v / 40,
					 v / 40 > 2 ? v - 80 : v % 40);
			first = 0;
		} else
			n = lws_snprintf(tmp, sizeof(tmp), ".%u", v);
		if (lws_x509_dn_put(out, max, pos, tmp, (size_t)n))
			return -1;
		v = 0;
	}

	return first ? -1 : 0;
}

static int
lws_x509_dn_put_value(char *out, size_t max, size_t *pos, const uint8_t *val,
		      size_t val_len)
{
	size_t i;

	for (i = 0; i < val_len; i++) {
		char c = (char)val[i];

		if (c == ',' || c == '+' || c == '"' || c == '\\' || c == '<' ||
		    c == '>' || c == ';' || (c == '#' && !i) ||
		    (c == ' ' && (!i || i == val_len - 1)))
			if (lws_x509_dn_put(out, max, pos, "\\", 1))
				return -1;
		if (!c)
			c = '?';
		if (lws_x509_dn_put(out, max, pos, &c, 1))
			return -1;
	}

	return 0;
}

static int
lws_x509_render_name(const uint8_t *name, size_t name_len, int get_cn,
		     char *out, size_t max_len, size_t *ppos)
{
	const uint8_t *p = name, *end = name + name_len;
	size_t len, pos = *ppos, i;
	int tag, found_cn = 0, first_rdn = 1;

	while (p < end) {
		const uint8_t *s_end;
		int first_atv = 1;

		/* RelativeDistinguishedName ::= SET OF AttributeTypeAndValue */
		if (lws_asn1_get_tlv(&p, end, &tag, &len) || tag != 0x31)
			return -1;
		s_end = p + len;

		if (!get_cn && !first_rdn &&
		    lws_x509_dn_put(out, max_len, &pos, ",", 1))
			return -1;
		first_rdn = 0;

		while (p < s_end) {
			const uint8_t *sq_end, *oid, *val;
			size_t oid_len, val_len;

			if (lws_asn1_get_tlv(&p, s_end, &tag, &len) || tag != 0x30)
				return -1;
			sq_end = p + len;
			if (lws_asn1_get_tlv(&p, sq_end, &tag, &len) || tag != 0x06)
				return -1;
			oid = p; oid_len = len; p += len;
			if (lws_asn1_get_tlv(&p, sq_end, &tag, &len))
				return -1;
			val = p; val_len = len; p += len;

			if (get_cn) {
				if (oid_len == 3 && oid[0] == 0x55 &&
				    oid[1] == 0x04 && oid[2] == 0x03) {
					if (val_len >= max_len)
						return -1;
					memcpy(out, val, val_len);
					out[val_len] = '\0';
					pos = val_len;
					found_cn = 1;
				}
				continue;
			}

			if (!first_atv &&
			    lws_x509_dn_put(out, max_len, &pos, "+", 1))
				return -1;
			first_atv = 0;

			for (i = 0; i < LWS_ARRAY_SIZE(lws_x501_attr_names); i++)
				if (oid_len == lws_x501_attr_names[i].oid_len &&
				    !memcmp(oid, lws_x501_attr_names[i].oid, oid_len))
					break;

			if (i < LWS_ARRAY_SIZE(lws_x501_attr_names)) {
				if (lws_x509_dn_put(out, max_len, &pos,
						    lws_x501_attr_names[i].name,
						    strlen(lws_x501_attr_names[i].name)))
					return -1;
			} else
				if (lws_x509_dn_put_oid(out, max_len, &pos,
							oid, oid_len))
					return -1;

			if (lws_x509_dn_put(out, max_len, &pos, "=", 1) ||
			    lws_x509_dn_put_value(out, max_len, &pos,
						  val, val_len))
				return -1;
		}
	}

	if (get_cn && !found_cn)
		return -1;

	out[pos] = '\0';
	*ppos = pos;

	return 0;
}

static int
lws_x509_extract_name(const uint8_t *name, size_t name_len, int get_cn,
		      union lws_tls_cert_info_results *buf, size_t max_len)
{
	size_t pos = 0;

	buf->ns.len = 0;
	if (lws_x509_render_name(name, name_len, get_cn, buf->ns.name, max_len, &pos))
		return -1;
	buf->ns.len = (int)pos;

	return 0;
}

/*
 * Walk the AuthorityKeyIdentifier extension value.  Returns 0 with buf
 * filled, 1 if the wanted component isn't present, -1 on malformed input
 * or if the caller's buffer is too small.
 */
static int
lws_x509_akid_component(const uint8_t *val, size_t val_len,
			enum lws_tls_cert_info type,
			union lws_tls_cert_info_results *buf, size_t len)
{
	const uint8_t *v = val, *v_end = val + val_len;
	size_t tlen;
	int tag;

	if (lws_asn1_get_tlv(&v, v_end, &tag, &tlen) || tag != 0x30)
		return -1;
	v_end = v + tlen;

	while (v < v_end) {
		if (lws_asn1_get_tlv(&v, v_end, &tag, &tlen))
			return -1;

		switch (tag & 0x1f) {
		case 0: /* keyIdentifier [0] IMPLICIT OCTET STRING */
			if (type != LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID)
				break;
			if (tlen > len)
				return -1;
			memcpy(buf->ns.name, v, tlen);
			buf->ns.len = (int)tlen;
			return 0;

		case 1: /* authorityCertIssuer [1] IMPLICIT GeneralNames */
		{
			const uint8_t *g = v, *g_end = v + tlen;
			size_t pos = 0;

			if (type != LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_ISSUER)
				break;

			/*
			 * Like the other backends, concatenate whatever
			 * GeneralNames are there; a directoryName is
			 * rendered as a DN, string forms are copied
			 */
			while (g < g_end) {
				size_t glen;
				int gtag;

				if (lws_asn1_get_tlv(&g, g_end, &gtag, &glen))
					return -1;

				if ((gtag & 0x1f) == 4) { /* directoryName [4] EXPLICIT Name */
					const uint8_t *d = g;
					size_t dlen;
					int dtag;

					if (lws_asn1_get_tlv(&d, g + glen, &dtag, &dlen) ||
					    dtag != 0x30)
						return -1;
					if (lws_x509_render_name(d, dlen, 0, buf->ns.name,
								 len, &pos))
						return -1;
				} else if ((gtag & 0x1f) == 1 || (gtag & 0x1f) == 2 ||
					   (gtag & 0x1f) == 6) {
					/* rfc822Name, dNSName, uniformResourceIdentifier */
					if (lws_x509_dn_put(buf->ns.name, len, &pos,
							    (const char *)g, glen))
						return -1;
				}
				g += glen;
			}

			if (!pos)
				return 1;
			buf->ns.name[pos] = '\0';
			buf->ns.len = (int)pos;
			return 0;
		}

		case 2: /* authorityCertSerialNumber [2] IMPLICIT INTEGER */
			if (type != LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_SERIAL)
				break;
			if (tlen > len)
				return -1;
			memcpy(buf->ns.name, v, tlen);
			buf->ns.len = (int)tlen;
			return 0;

		default:
			break;
		}
		v += tlen;
	}

	return 1;
}

/*
 * BearSSL gives cert validity times as a day count from year 0 plus seconds
 * in the day, both taken from the (attacker-chosen) cert.  Converting to a
 * unix time_t is only meaningful inside a sane window: before the epoch the
 * unsigned subtraction wraps, and absurdly distant dates overflow a 32-bit
 * time_t.  Refuse both rather than report an arbitrary time
 */

#define LWS_X509_DAYS_TO_EPOCH	719528	/* 0000-01-01 .. 1970-01-01 */
#define LWS_X509_DAYS_MAX	3652060	/* .. 9999-12-31 */

static int
lws_x509_days_to_time(uint32_t days, uint32_t seconds,
		      union lws_tls_cert_info_results *buf)
{
	int64_t t;

	if (days < LWS_X509_DAYS_TO_EPOCH ||
	    days > LWS_X509_DAYS_TO_EPOCH + LWS_X509_DAYS_MAX ||
	    seconds >= 86400)
		return -1;

	t = (int64_t)(days - LWS_X509_DAYS_TO_EPOCH) * 86400ll +
	    (int64_t)seconds;

	/* and it has to survive the platform's time_t */
	if ((int64_t)(time_t)t != t)
		return -1;

	buf->time = (time_t)t;

	return 0;
}

int lws_x509_info(struct lws_x509_cert *x509, enum lws_tls_cert_info type, union lws_tls_cert_info_results *buf, size_t len) {
	buf->ns.len = 0;

	if (!x509 || !x509->der) return -1;

	/*
	 * Same contract as the openssl / mbedtls / openhitls backends: a zero
	 * len means the caller is using the union's own 64-byte name field
	 */
	if (!len)
		len = sizeof(buf->ns.name);

	if (type == LWS_TLS_CERT_INFO_DER_RAW) {
		buf->ns.len = (int)x509->der_len;
		if (x509->der_len > len)
			return -1;
		memcpy(buf->ns.name, x509->der, x509->der_len);
		return 0;
	}

	if (type == LWS_TLS_CERT_INFO_VALIDITY_FROM || type == LWS_TLS_CERT_INFO_VALIDITY_TO || type == LWS_TLS_CERT_INFO_OPAQUE_PUBLIC_KEY) {
		br_x509_decoder_context dc;
		br_x509_decoder_init(&dc, NULL, NULL);
		br_x509_decoder_push(&dc, x509->der, x509->der_len);
		if (br_x509_decoder_last_error(&dc) != 0) return -1;

		if (type == LWS_TLS_CERT_INFO_VALIDITY_FROM)
			return lws_x509_days_to_time(dc.notbefore_days,
						     dc.notbefore_seconds, buf);
		if (type == LWS_TLS_CERT_INFO_VALIDITY_TO)
			return lws_x509_days_to_time(dc.notafter_days,
						     dc.notafter_seconds, buf);
		if (type == LWS_TLS_CERT_INFO_OPAQUE_PUBLIC_KEY) {
			br_x509_pkey *pk = br_x509_decoder_get_pkey(&dc);
			if (!pk) return -1;
			if (pk->key_type == BR_KEYTYPE_RSA) {
				/* Fake an opaque representation for LWS compatibility.
				 * OpenSSL exports N and E as hex. Here we can just dump the raw N and E, but
				 * BearSSL has no native opaque comparison. JIT_TRUST just memcmps them if they are identical. */
				if (pk->key.rsa.nlen + pk->key.rsa.elen > len) return -1;
				memcpy(buf->ns.name, pk->key.rsa.n, pk->key.rsa.nlen);
				memcpy(buf->ns.name + pk->key.rsa.nlen, pk->key.rsa.e, pk->key.rsa.elen);
				buf->ns.len = (int)(pk->key.rsa.nlen + pk->key.rsa.elen);
				return 0;
			}
			if (pk->key_type == BR_KEYTYPE_EC) {
				if (pk->key.ec.qlen > len) return -1;
				memcpy(buf->ns.name, pk->key.ec.q, pk->key.ec.qlen);
				buf->ns.len = (int)pk->key.ec.qlen;
				return 0;
			}
			return -1;
		}
	}

	/* Custom ASN.1 extraction for CN, Issuer, SPKI, usage, AKID, SKID */
	const uint8_t *p = x509->der, *end = x509->der + x509->der_len;
	int tag; size_t tlen;

	if (lws_asn1_get_tlv(&p, end, &tag, &tlen) || tag != 0x30) return -1;
	end = p + tlen;

	if (lws_asn1_get_tlv(&p, end, &tag, &tlen) || tag != 0x30) return -1;
	const uint8_t *tbs_end = p + tlen;

	/* 1. Version [0] EXPLICIT INTEGER OPTIONAL */
	if (p < tbs_end && (*p & 0xDF) == 0x80) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen)) return -1;
		p += tlen;
	}
	/* 2. SerialNumber INTEGER */
	if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) || tag != 0x02) return -1;
	p += tlen;
	/* 3. Signature AlgorithmIdentifier */
	if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) || tag != 0x30) return -1;
	p += tlen;
	/* 4. Issuer Name */
	if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) || tag != 0x30) return -1;
	if (type == LWS_TLS_CERT_INFO_ISSUER_NAME) return lws_x509_extract_name(p, tlen, 0, buf, len);
	p += tlen;

	/* 5. Validity SEQUENCE */
	if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) || tag != 0x30) return -1;
	p += tlen;
	/* 6. Subject Name */
	if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) || tag != 0x30) return -1;
	if (type == LWS_TLS_CERT_INFO_COMMON_NAME) return lws_x509_extract_name(p, tlen, 1, buf, len);
	p += tlen;

	/* 7. SubjectPublicKeyInfo SEQUENCE */
	const uint8_t *spki = p;
	if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) || tag != 0x30) return -1;
	if (type == LWS_TLS_CERT_INFO_DER_SPKI) {
		size_t spki_len = (size_t)(p - spki) + tlen;

		/* documented size-query: report the needed size on too-small */
		buf->ns.len = (int)spki_len;
		if (spki_len > len) return -1;
		memcpy(buf->ns.name, spki, spki_len);
		return 0;
	}
	p += tlen;

	/* 8. IssuerUniqueID [1] IMPLICIT BIT STRING OPTIONAL */
	if (p < tbs_end && (*p & 0xDF) == 0x81) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen)) return -1;
		p += tlen;
	}
	/* 9. SubjectUniqueID [2] IMPLICIT BIT STRING OPTIONAL */
	if (p < tbs_end && (*p & 0xDF) == 0x82) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen)) return -1;
		p += tlen;
	}
	/* 10. Extensions [3] EXPLICIT Extensions OPTIONAL */
	if (p < tbs_end && (*p & 0xDF) == 0x83) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen)) return -1;
		if (lws_asn1_get_tlv(&p, p + tlen, &tag, &tlen) || tag != 0x30) return -1;
		const uint8_t *ext_end = p + tlen;
		while (p < ext_end) {
			if (lws_asn1_get_tlv(&p, ext_end, &tag, &tlen) || tag != 0x30) return -1;
			const uint8_t *e_end = p + tlen;
			if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen) || tag != 0x06) return -1;
			const uint8_t *oid = p; size_t oid_len = tlen; p += tlen;
			if (p < e_end && *p == 0x01) {
				if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen)) return -1;
				p += tlen;
			}
			if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen) || tag != 0x04) return -1;
			const uint8_t *val = p; size_t val_len = tlen; p += tlen;

			if (oid_len != 3 || oid[0] != 0x55 || oid[1] != 0x1d)
				continue;

			switch (oid[2]) {
			case 0x0f: /* keyUsage: BIT STRING */
			{
				const uint8_t *v = val;
				int vtag; size_t vlen;

				if (type != LWS_TLS_CERT_INFO_USAGE)
					break;
				if (lws_asn1_get_tlv(&v, val + val_len, &vtag, &vlen) ||
				    vtag != 0x03 || vlen < 2)
					return -1;
				/*
				 * v[0] is the unused-bits count; the flag bytes
				 * that follow are already in the layout openssl
				 * and mbedtls expose (digitalSignature = 0x80,
				 * ... decipherOnly = 0x8000)
				 */
				buf->usage = v[1];
				if (vlen > 2)
					buf->usage |= (unsigned int)v[2] << 8;
				return 0;
			}

			case 0x23: /* authorityKeyIdentifier */
				if (type != LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID &&
				    type != LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_ISSUER &&
				    type != LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_SERIAL)
					break;
				return lws_x509_akid_component(val, val_len, type, buf, len);

			case 0x0e: /* subjectKeyIdentifier: OCTET STRING */
			{
				const uint8_t *v = val;
				int vtag; size_t vlen;

				if (type != LWS_TLS_CERT_INFO_SUBJECT_KEY_ID)
					break;
				if (lws_asn1_get_tlv(&v, val + val_len, &vtag, &vlen) ||
				    vtag != 0x04)
					return -1;
				if (vlen > len) return -1;
				memcpy(buf->ns.name, v, vlen);
				buf->ns.len = (int)vlen;
				return 0;
			}

			default:
				break;
			}
		}
	}

	switch (type) {
	case LWS_TLS_CERT_INFO_USAGE:
	case LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID:
	case LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_ISSUER:
	case LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_SERIAL:
	case LWS_TLS_CERT_INFO_SUBJECT_KEY_ID:
		/* the extension isn't there: "not present", as openssl says */
		return 1;
	case LWS_TLS_CERT_INFO_VERIFIED:
		/*
		 * a bare cert carries no chain result... it is the connection
		 * that knows, so lws_tls_peer_cert_info() answers this one.
		 * Leave the union in a fail-closed state for any caller that
		 * ignores our return
		 */
		buf->verified = 0;
		return -1;
	default:
		return -1;
	}
}

int lws_x509_verify(struct lws_x509_cert *x509, struct lws_x509_cert *trusted, const char *common_name);

#if defined(LWS_WITH_JOSE)
int lws_x509_public_to_jwk(struct lws_jwk *jwk, struct lws_x509_cert *x509,
			   const char *curves, int rsa_min_bits)
{
	br_x509_decoder_context dc;
	br_x509_pkey *pk;
	size_t coord_len;

	memset(jwk, 0, sizeof(*jwk));

	br_x509_decoder_init(&dc, 0, 0);
	br_x509_decoder_push(&dc, x509->der, x509->der_len);
	pk = br_x509_decoder_get_pkey(&dc);

	if (!pk) {
		lwsl_err("%s: cert decoding failed\n", __func__);
		return -1;
	}

	switch (pk->key_type) {
	case BR_KEYTYPE_RSA:
		lwsl_notice("%s: RSA key\n", __func__);
		jwk->kty = LWS_GENCRYPTO_KTY_RSA;

		if (rsa_min_bits && pk->key.rsa.nlen * 8 < (unsigned int)rsa_min_bits) {
			lwsl_err("%s: RSA key size %d < %d\n", __func__,
				 (int)(pk->key.rsa.nlen * 8), rsa_min_bits);
			goto bail;
		}

		jwk->e[LWS_GENCRYPTO_RSA_KEYEL_E].buf = lws_malloc(pk->key.rsa.elen, "certjwk");
		jwk->e[LWS_GENCRYPTO_RSA_KEYEL_N].buf = lws_malloc(pk->key.rsa.nlen, "certjwk");
		if (!jwk->e[LWS_GENCRYPTO_RSA_KEYEL_E].buf || !jwk->e[LWS_GENCRYPTO_RSA_KEYEL_N].buf)
			goto bail;

		jwk->e[LWS_GENCRYPTO_RSA_KEYEL_E].len = (uint32_t)pk->key.rsa.elen;
		memcpy(jwk->e[LWS_GENCRYPTO_RSA_KEYEL_E].buf, pk->key.rsa.e, pk->key.rsa.elen);

		jwk->e[LWS_GENCRYPTO_RSA_KEYEL_N].len = (uint32_t)pk->key.rsa.nlen;
		memcpy(jwk->e[LWS_GENCRYPTO_RSA_KEYEL_N].buf, pk->key.rsa.n, pk->key.rsa.nlen);
		break;

	case BR_KEYTYPE_EC:
		lwsl_notice("%s: EC key\n", __func__);
		jwk->kty = LWS_GENCRYPTO_KTY_EC;

		if (!curves) {
			lwsl_err("%s: ec curves not allowed\n", __func__);
			goto bail;
		}

		if (lws_genec_confirm_curve_allowed_by_tls_id(curves, pk->key.ec.curve, jwk))
			goto bail;

		if (pk->key.ec.qlen < 1 || pk->key.ec.q[0] != 0x04) {
			lwsl_err("%s: Unsupported EC point format\n", __func__);
			goto bail;
		}

		coord_len = (pk->key.ec.qlen - 1) / 2;

		jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].buf = lws_malloc(coord_len, "certjwk");
		jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].buf = lws_malloc(coord_len, "certjwk");
		if (!jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].buf || !jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].buf)
			goto bail;

		jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].len = (uint32_t)coord_len;
		memcpy(jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].buf, pk->key.ec.q + 1, coord_len);

		jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].len = (uint32_t)coord_len;
		memcpy(jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].buf, pk->key.ec.q + 1 + coord_len, coord_len);
		break;

	default:
		lwsl_err("%s: key type %d not supported\n", __func__, pk->key_type);
		return -1;
	}

	return 0;

bail:
	lws_jwk_destroy(jwk);
	return -1;
}

struct der_buf {
	unsigned char buf[4096];
	size_t len;
	unsigned char overflow;
};

static void
pem_der_dest(void *dest_ctx, const void *data, size_t len)
{
	struct der_buf *db = (struct der_buf *)dest_ctx;

	if (db->len + len > sizeof(db->buf)) {
		db->overflow = 1;
		return;
	}

	memcpy(db->buf + db->len, data, len);
	db->len += len;
}

/*
 * Walk the eight INTEGERs of an RSAPrivateKey SEQUENCE with the bounded
 * TLV walker; the returned element pointers aim into the DER buffer, in
 * DER order n, e, d, p, q, dp, dq, qinv
 */
static int
rsa_der_walk_seq(const uint8_t *seq, size_t seq_len,
		 const uint8_t *els[8], size_t el_lens[8])
{
	const uint8_t *p = seq, *end = seq + seq_len;
	int tag, i;

	/* version */
	if (lws_asn1_get_tlv(&p, end, &tag, &el_lens[0]) || tag != 0x02)
		return -1;
	p += el_lens[0];

	for (i = 0; i < 8; i++) {
		if (lws_asn1_get_tlv(&p, end, &tag, &el_lens[i]) || tag != 0x02)
			return -1;
		els[i] = p;
		p += el_lens[i];
	}

	/*
	 * canonical unsigned-minimal form (DER INTEGERs may carry sign
	 * padding zeros), as the cert side and bearssl key ops expect
	 */
	for (i = 0; i < 8; i++)
		while (el_lens[i] > 1 && els[i][0] == 0) {
			els[i]++;
			el_lens[i]--;
		}

	return 0;
}

/*
 * Walk an RSAPrivateKey, either raw or PKCS#8-wrapped; anything else
 * (including an EC key) is rejected
 */
static int
rsa_der_walk(const uint8_t *der, size_t der_len,
	     const uint8_t *els[8], size_t el_lens[8])
{
	const uint8_t *p = der, *end = der + der_len, *seq;
	size_t n, seq_len;
	int tag;

	if (lws_asn1_get_tlv(&p, end, &tag, &seq_len) || tag != 0x30)
		return -1;
	seq = p;

	/* version */
	if (lws_asn1_get_tlv(&p, end, &tag, &n) || tag != 0x02)
		return -1;
	p += n;

	if (p < end && *p == 0x30) {
		/* PKCS#8 OneAsymmetricKey: SEQUENCE algid, OCTET STRING key */

		if (lws_asn1_get_tlv(&p, end, &tag, &n) || tag != 0x30)
			return -1;
		p += n;

		if (lws_asn1_get_tlv(&p, end, &tag, &n) || tag != 0x04 ||
		    n < 2)
			return -1;

		/* the wrapped key is itself a DER SEQUENCE */
		return rsa_der_walk(p, n, els, el_lens);
	}

	return rsa_der_walk_seq(seq, seq_len, els, el_lens);
}

int lws_x509_jwk_privkey_pem(struct lws_context *cx, struct lws_jwk *jwk,
			     void *pem, size_t len, const char *passphrase)
{
	static const int rsa_el_map[8] = {
		LWS_GENCRYPTO_RSA_KEYEL_N, LWS_GENCRYPTO_RSA_KEYEL_E,
		LWS_GENCRYPTO_RSA_KEYEL_D, LWS_GENCRYPTO_RSA_KEYEL_P,
		LWS_GENCRYPTO_RSA_KEYEL_Q, LWS_GENCRYPTO_RSA_KEYEL_DP,
		LWS_GENCRYPTO_RSA_KEYEL_DQ, LWS_GENCRYPTO_RSA_KEYEL_QI,
	};
	br_skey_decoder_context sc;
	struct der_buf db;
	br_pem_decoder_context pc;
	const uint8_t *p = (const uint8_t *)pem;
	size_t remaining = len;
	int ret = -1;

	/*
	 * The caller's jwk already carries the matching public parts from
	 * lws_x509_public_to_jwk(); we add the private elements to it
	 */

	memset(&db, 0, sizeof(db));
	memset(&sc, 0, sizeof(sc));

	br_pem_decoder_init(&pc);
	br_pem_decoder_setdest(&pc, pem_der_dest, &db);

	while (remaining > 0) {
		size_t pushed = br_pem_decoder_push(&pc, p, remaining);

		p += pushed;
		remaining -= pushed;

		switch (br_pem_decoder_event(&pc)) {
		case BR_PEM_BEGIN_OBJ:
			if (!strncmp(br_pem_decoder_name(&pc),
				     "ENCRYPTED PRIVATE KEY", 21)) {
				lwsl_err("%s: BearSSL provides no encrypted "
					 "private key PEM pieces\n", __func__);
				goto out;
			}
			break;

		case BR_PEM_END_OBJ:
			goto done;

		default:
			break;
		}
	}

done:
	if (db.overflow || db.len < 8) {
		lwsl_err("%s: privkey decode failed\n", __func__);
		goto out;
	}

	/* RSA: the DER carries n and e too, so the key can be confirmed
	 * against the jwk's public parts exactly */

	{
		const uint8_t *els[8];
		size_t el_lens[8];
		int n;

		if (!rsa_der_walk(db.buf, db.len, els, el_lens)) {
			if (jwk->kty != LWS_GENCRYPTO_KTY_RSA) {
				lwsl_err("%s: RSA privkey, non-RSA jwk\n", __func__);
				goto bail;
			}

			if (el_lens[1] != jwk->e[rsa_el_map[1]].len ||
			    lws_timingsafe_bcmp(els[1],
					jwk->e[rsa_el_map[1]].buf,
					(unsigned int)el_lens[1]) ||
			    el_lens[0] != jwk->e[rsa_el_map[0]].len ||
			    lws_timingsafe_bcmp(els[0],
					jwk->e[rsa_el_map[0]].buf,
					(unsigned int)el_lens[0])) {
				lwsl_err("%s: privkey doesn't match jwk pubkey\n",
					 __func__);
				goto bail;
			}

			for (n = 2; n < 8; n++) {
				jwk->e[rsa_el_map[n]].buf =
						lws_malloc(el_lens[n], "certjwk");
				if (!jwk->e[rsa_el_map[n]].buf)
					goto bail;
				jwk->e[rsa_el_map[n]].len = (uint32_t)el_lens[n];
				memcpy(jwk->e[rsa_el_map[n]].buf, els[n],
				       el_lens[n]);
			}

			ret = 0;
			goto out;
		}
	}

	/* EC */

	{
		const br_ec_private_key *ec;

		br_skey_decoder_init(&sc);
		br_skey_decoder_push(&sc, db.buf, db.len);
		if (br_skey_decoder_last_error(&sc) ||
		    br_skey_decoder_key_type(&sc) != BR_KEYTYPE_EC) {
			lwsl_err("%s: privkey decode failed\n", __func__);
			goto out;
		}

		if (jwk->kty != LWS_GENCRYPTO_KTY_EC) {
			lwsl_err("%s: EC privkey, non-EC jwk\n", __func__);
			goto bail;
		}

		ec = br_skey_decoder_get_ec(&sc);
		if (!ec)
			goto bail;

		{
			unsigned char kbuf[BR_EC_KBUF_PUB_MAX_SIZE];
			br_ec_public_key pub;
			size_t coord_len;

			/*
			 * Confirm the private key belongs to the cert...
			 * without deriving the public point from the scalar,
			 * any other key on the same curve is accepted, since
			 * every P-256 x is 32 bytes
			 */

			memset(&pub, 0, sizeof(pub));
			if (!br_ec_compute_pub(br_ec_get_default(), &pub, kbuf,
					       ec) ||
			    pub.qlen < 3 || !(pub.qlen & 1) ||
			    pub.q[0] != 0x04) {
				lwsl_err("%s: unable to derive EC pubkey\n",
					 __func__);
				goto bail;
			}

			coord_len = (pub.qlen - 1) / 2;

			if (coord_len != jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].len ||
			    !jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].buf ||
			    lws_timingsafe_bcmp(pub.q + 1,
					jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].buf,
					(unsigned int)coord_len) ||
			    coord_len != jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].len ||
			    !jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].buf ||
			    lws_timingsafe_bcmp(pub.q + 1 + coord_len,
					jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].buf,
					(unsigned int)coord_len)) {
				lwsl_err("%s: EC privkey doesn't match jwk "
					 "pubkey\n", __func__);
				goto bail;
			}
		}

		jwk->e[LWS_GENCRYPTO_EC_KEYEL_D].buf = lws_malloc(ec->xlen, "certjwk");
		if (!jwk->e[LWS_GENCRYPTO_EC_KEYEL_D].buf)
			goto bail;

		jwk->e[LWS_GENCRYPTO_EC_KEYEL_D].len = (uint32_t)ec->xlen;
		memcpy(jwk->e[LWS_GENCRYPTO_EC_KEYEL_D].buf, ec->x, ec->xlen);

		ret = 0;
		goto out;
	}

bail:
	lws_jwk_destroy(jwk);

out:
	/* db is the DER private key, the decoders hold pieces of it */
	lws_explicit_bzero(&db, sizeof(db));
	lws_explicit_bzero(&sc, sizeof(sc));
	lws_explicit_bzero(&pc, sizeof(pc));

	return ret;
}
#endif

/*
 * Nonzero if the cert's subjectAltName has the address ads as an iPAddress,
 * which is the 4 or 16 bytes of it (RFC 5280 4.2.1.6).  Anything we can't
 * follow in the cert is "no".
 */

static int
lws_x509_has_address(const struct lws_x509_cert *x509, const uint8_t *ads,
		     size_t ads_len)
{
	const uint8_t *p, *end, *tbs_end, *ext_end, *e_end, *oid;
	size_t tlen, oid_len;
	int tag, n;

	if (!x509 || !x509->der || !ads_len)
		return 0;

	p = x509->der;
	end = p + x509->der_len;

	/* Certificate, and the TBSCertificate it starts with */
	if (lws_asn1_get_tlv(&p, end, &tag, &tlen) || tag != 0x30)
		return 0;
	end = p + tlen;
	if (lws_asn1_get_tlv(&p, end, &tag, &tlen) || tag != 0x30)
		return 0;
	tbs_end = p + tlen;

	/* version [0] EXPLICIT, optional */
	if (p < tbs_end && *p == 0xa0) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen))
			return 0;
		p += tlen;
	}

	/* serialNumber, signature, issuer, validity, subject, SPKI */
	for (n = 0; n < 6; n++) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen))
			return 0;
		p += tlen;
	}

	/* issuerUniqueID [1] and subjectUniqueID [2] IMPLICIT, optional */
	while (p < tbs_end && ((*p & 0xdf) == 0x81 || (*p & 0xdf) == 0x82)) {
		if (lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen))
			return 0;
		p += tlen;
	}

	/* extensions [3] EXPLICIT SEQUENCE OF Extension */
	if (p >= tbs_end || *p != 0xa3 ||
	    lws_asn1_get_tlv(&p, tbs_end, &tag, &tlen) ||
	    lws_asn1_get_tlv(&p, p + tlen, &tag, &tlen) || tag != 0x30)
		return 0;
	ext_end = p + tlen;

	while (p < ext_end) {
		/* Extension: extnID, optional critical, extnValue */
		if (lws_asn1_get_tlv(&p, ext_end, &tag, &tlen) || tag != 0x30)
			return 0;
		e_end = p + tlen;
		if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen) || tag != 0x06)
			return 0;
		oid = p;
		oid_len = tlen;
		p += tlen;
		if (p < e_end && *p == 0x01) {
			if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen))
				return 0;
			p += tlen;
		}
		if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen) || tag != 0x04)
			return 0;

		/* id-ce-subjectAltName is 2.5.29.17, and there is only one */
		if (oid_len != 3 || oid[0] != 0x55 || oid[1] != 0x1d ||
		    oid[2] != 0x11) {
			p = e_end;
			continue;
		}

		/* GeneralNames: iPAddress is [7] IMPLICIT OCTET STRING */
		if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen) || tag != 0x30)
			return 0;
		e_end = p + tlen;
		while (p < e_end) {
			if (lws_asn1_get_tlv(&p, e_end, &tag, &tlen))
				return 0;
			if (tag == 0x87 && tlen == ads_len &&
			    !memcmp(p, ads, ads_len))
				return 1;
			p += tlen;
		}

		return 0;
	}

	return 0;
}

static void
wrap_start_chain(const br_x509_class **ctx, const char *server_name)
{
	lws_tls_conn *conn = lws_container_of((br_x509_minimal_context *)ctx, lws_tls_conn, x509_ctx);
	int n;

	conn->capturing_peer_cert = 1;
	conn->peer_ads_len = 0;
	if (conn->peer_cert) lws_x509_destroy(&conn->peer_cert);
	/*
	 * The client sends its SNI even when it was told not to check the
	 * cert's name against it: then a NULL name has the check skipped
	 */
	if (conn->tls_use_ssl & LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK)
		server_name = NULL;
	else if (conn->client_hostname) {
		/*
		 * BearSSL checks the name against the cert's dNSName SANs, or
		 * its CN: it has nothing for a server reached by an address.
		 * So it isn't asked, and wrap_end_chain() looks for the
		 * address in the cert we captured.
		 */
		n = lws_parse_numeric_address(conn->client_hostname,
					      conn->peer_ads,
					      sizeof(conn->peer_ads));
		if (n == 4 || n == 16) {
			conn->peer_ads_len = (uint8_t)n;
			server_name = NULL;
		}
	}
	br_x509_minimal_vtable.start_chain(ctx, server_name);
}

/*
 * length here is the 24-bit per-certificate length announced in the peer's
 * Certificate message, ie, up to 16MB, and it arrives before any of the
 * certificate body does.  Our copy of the cert is a convenience for
 * lws_tls_peer_cert_info() and JIT trust, so simply decline to capture
 * anything implausibly large rather than let an unauthenticated peer direct
 * tens of MB of heap per connection.  Real leaf certs are 1 - 2KB
 */

#define LWS_BEARSSL_MAX_CAPTURED_CERT 32768

static void
wrap_start_cert(const br_x509_class **ctx, uint32_t length)
{
	lws_tls_conn *conn = lws_container_of((br_x509_minimal_context *)ctx, lws_tls_conn, x509_ctx);

	if (length && length <= LWS_BEARSSL_MAX_CAPTURED_CERT) {
		if (conn->capturing_peer_cert) {
			if (!lws_x509_create(&conn->peer_cert)) {
				conn->peer_cert->der = lws_malloc(length, "peer_cert");
				if (!conn->peer_cert->der)
					lws_x509_destroy(&conn->peer_cert);
				else {
					conn->peer_cert->der_len = 0;
					conn->peer_cert->der_max = length;
				}
			}
		}
#if defined(LWS_WITH_TLS_JIT_TRUST)
		if (!lws_x509_create(&conn->temp_cert)) {
			conn->temp_cert->der = lws_malloc(length, "temp_cert");
			if (!conn->temp_cert->der)
				lws_x509_destroy(&conn->temp_cert);
			else {
				conn->temp_cert->der_len = 0;
				conn->temp_cert->der_max = length;
			}
		}
#endif
	} else
		if (length)
			lwsl_notice("%s: declining to capture %u byte cert\n",
				    __func__, (unsigned int)length);

	br_x509_minimal_vtable.start_cert(ctx, length);
}

static void
wrap_append(const br_x509_class **ctx, const unsigned char *buf, size_t len)
{
	lws_tls_conn *conn = lws_container_of((br_x509_minimal_context *)ctx, lws_tls_conn, x509_ctx);

	/*
	 * BearSSL only appends the number of bytes it announced at
	 * start_cert(), but the buffer size is derived from a peer-controlled
	 * length, so confirm it rather than trust it
	 */

	if (conn->capturing_peer_cert && conn->peer_cert && conn->peer_cert->der &&
	    conn->peer_cert->der_len + len <= conn->peer_cert->der_max) {
		memcpy(conn->peer_cert->der + conn->peer_cert->der_len, buf, len);
		conn->peer_cert->der_len += len;
	}
#if defined(LWS_WITH_TLS_JIT_TRUST)
	if (conn->temp_cert && conn->temp_cert->der &&
	    conn->temp_cert->der_len + len <= conn->temp_cert->der_max) {
		memcpy(conn->temp_cert->der + conn->temp_cert->der_len, buf, len);
		conn->temp_cert->der_len += len;
	}
#endif
	br_x509_minimal_vtable.append(ctx, buf, len);
}

static void
wrap_end_cert(const br_x509_class **ctx)
{
	lws_tls_conn *conn = lws_container_of((br_x509_minimal_context *)ctx, lws_tls_conn, x509_ctx);
	if (conn->capturing_peer_cert) {
		conn->capturing_peer_cert = 0; /* EE cert is the first one, stop capturing after it ends */
	}
#if defined(LWS_WITH_TLS_JIT_TRUST)
	if (conn->wsi && conn->temp_cert && conn->wsi->io->tls.kid_chain.count < LWS_ARRAY_SIZE(conn->wsi->io->tls.kid_chain.akid)) {
		union lws_tls_cert_info_results ci;
		/*
		 * len is the usable size of ci.ns.name[]... passing 0 makes the
		 * backend's "does it fit" test fail for every real key
		 * identifier, so no KID would ever be captured and JIT trust
		 * could never engage
		 */
		if (!lws_x509_info(conn->temp_cert, LWS_TLS_CERT_INFO_SUBJECT_KEY_ID, &ci, sizeof(ci.ns.name)))
			lws_tls_kid_copy(&ci, &conn->wsi->io->tls.kid_chain.skid[conn->wsi->io->tls.kid_chain.count]);
		if (!lws_x509_info(conn->temp_cert, LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID, &ci, sizeof(ci.ns.name)))
			lws_tls_kid_copy(&ci, &conn->wsi->io->tls.kid_chain.akid[conn->wsi->io->tls.kid_chain.count]);
		conn->wsi->io->tls.kid_chain.count++;
	}
	if (conn->temp_cert) lws_x509_destroy(&conn->temp_cert);
#endif
	br_x509_minimal_vtable.end_cert(ctx);
}

static unsigned
wrap_end_chain(const br_x509_class **ctx)
{
	lws_tls_conn *conn = lws_container_of((br_x509_minimal_context *)ctx, lws_tls_conn, x509_ctx);
	unsigned err = br_x509_minimal_vtable.end_chain(ctx);

	/*
	 * The name is an address, so it is ours to check, see
	 * wrap_start_chain().  BearSSL looks at the name before it looks at
	 * who signed the chain, so a name that is wrong is what is reported
	 * for an untrusted chain too, as LCCSCF_ALLOW_SELFSIGNED expects.
	 */
	if (conn->peer_ads_len && (!err || err == BR_ERR_X509_NOT_TRUSTED) &&
	    !lws_x509_has_address(conn->peer_cert, conn->peer_ads,
				  conn->peer_ads_len))
		err = BR_ERR_X509_BAD_SERVER_NAME;

	/*
	 * record the real chain result for LWS_TLS_CERT_INFO_VERIFIED; the
	 * LCCSCF_ALLOW_* bypasses below let the connection continue, but they
	 * do not make the peer "verified"
	 */
	conn->peer_cert_verified = !err;

	if (!err)
		return 0;

	/*
	 * BR_ERR_X509_EXPIRED is never forgiven here, LCCSCF_ALLOW_EXPIRED or
	 * not.  BearSSL stops at the first problem it finds in a chain, and
	 * it looks at a cert's dates before its name, its key, and the
	 * signature of the cert below it: an expired result says nothing
	 * else about the chain was checked, including who signed it.
	 * lws_tls_client_connect() has LCCSCF_ALLOW_EXPIRED waive only the
	 * dates, with a time source that finds every cert in date, so the
	 * rest of the validation still happens and decides the result.
	 */

	/*
	 * LCCSCF_ALLOW_INSECURE means we don't care about the trust status of
	 * the peer cert at all, eg, we are probing it to report on it; any
	 * validation result is acceptable
	 */
	if (conn->tls_use_ssl & LCCSCF_ALLOW_INSECURE) {
		lwsl_notice("%s: bypassing validation err %u due to ALLOW_INSECURE\n", __func__, err);
		return 0;
	}

	if (err == BR_ERR_X509_NOT_TRUSTED && (conn->tls_use_ssl & LCCSCF_ALLOW_SELFSIGNED)) {
		lwsl_notice("%s: bypassing validation err %u due to ALLOW_SELFSIGNED\n", __func__, err);
		return 0;
	}

	return err;
}

static const br_x509_pkey *
wrap_get_pkey(const br_x509_class *const *ctx, unsigned *usages)
{
	lws_tls_conn *conn = lws_container_of((br_x509_minimal_context *)ctx, lws_tls_conn, x509_ctx);
	const br_x509_pkey *pkey = br_x509_minimal_vtable.get_pkey(ctx, usages);

	if (!pkey && (conn->tls_use_ssl & (LCCSCF_ALLOW_SELFSIGNED | LCCSCF_ALLOW_INSECURE))) {
		if (usages)
			*usages = conn->x509_ctx.key_usages;
		return &conn->x509_ctx.pkey;
	}

	return pkey;
}

void lws_bearssl_x509_wrap_conn(lws_tls_conn *conn)
{
	memcpy(&conn->x509_vtable, &br_x509_minimal_vtable, sizeof(br_x509_class));
	conn->x509_vtable.start_chain = wrap_start_chain;
	conn->x509_vtable.start_cert = wrap_start_cert;
	conn->x509_vtable.append = wrap_append;
	conn->x509_vtable.end_cert = wrap_end_cert;
	conn->x509_vtable.end_chain = wrap_end_chain;
	conn->x509_vtable.get_pkey = wrap_get_pkey;
	conn->x509_ctx.vtable = &conn->x509_vtable;
}

int lws_tls_server_certs_load(struct lws_vhost *vhost, struct lws *wsi, const char *cert, const char *private_key, const char *mem_cert, size_t len_mem_cert, const char *mem_privkey, size_t mem_privkey_len)

{
	struct lws_tls_ctx *ctx;
	int err;

	if (!vhost->tls.ssl_ctx)
		return 1;

	ctx = (struct lws_tls_ctx *)vhost->tls.ssl_ctx;

	/*
	 * We use lws_tls_alloc_pem_to_der_file to get the DER representation
	 * and then allocate it into ctx->chain and ctx->rsa_key / ctx->ec_key
	 */
	if (cert || mem_cert) {
		uint8_t *buf;
		lws_filepos_t amount;
		lwsl_notice("%s: cert=%s\n", __func__, cert ? cert : "null");
		if (!lws_tls_alloc_pem_to_der_file(vhost->context, cert, mem_cert, len_mem_cert, &buf, &amount)) {
			ctx->chain = lws_zalloc(sizeof(br_x509_certificate), "bearssl chain");
			if (!ctx->chain) {
				lws_free(buf);
				return 1;
			}
			ctx->chain[0].data = buf;
			ctx->chain[0].data_len = (size_t)amount;
			ctx->chain_len = 1;
			lwsl_notice("%s: cert loaded ok, chain=%p\n", __func__, ctx->chain);
		} else {
			lwsl_err("%s: failed to load cert\n", __func__);
			return 1;
		}
	}

	if (private_key || mem_privkey) {
		uint8_t *buf;
		lws_filepos_t amount;
		if (!lws_tls_alloc_pem_to_der_file(vhost->context, private_key, mem_privkey, mem_privkey_len, &buf, &amount)) {
			/*
			 * the decoder does not copy; rsa_key / ec_key point
			 * into buf, so the ctx takes ownership of it
			 */
			ctx->key_buf = buf;
			ctx->key_buf_len = (size_t)amount;
			br_skey_decoder_init(&ctx->skc);
			br_skey_decoder_push(&ctx->skc, buf, amount);
			err = br_skey_decoder_last_error(&ctx->skc);
			if (err == 0) {
				int type = br_skey_decoder_key_type(&ctx->skc);
				if (type == BR_KEYTYPE_RSA) {
					const br_rsa_private_key *rk = br_skey_decoder_get_rsa(&ctx->skc);
					ctx->is_rsa = 1;
					ctx->rsa_key = *rk;
				} else if (type == BR_KEYTYPE_EC) {
					const br_ec_private_key *ek = br_skey_decoder_get_ec(&ctx->skc);
					ctx->is_rsa = 0;
					ctx->ec_key = *ek;
				}
			} else {
				lwsl_err("%s: failed to decode private key: %d\n", __func__, err);
				return 1;
			}
		} else {
			lwsl_err("%s: failed to load private key\n", __func__);
			return 1;
		}
	}

	return 0;
}
/*
 * Client-certificate (mutual TLS) support on the server side is NOT
 * implemented on this backend: nothing here arms a CertificateRequest, and
 * BearSSL's server engine is built with br_ssl_server_init_full_{rsa,ec}(),
 * which installs no client-certificate policy.
 *
 * So the only safe thing to do with a vhost that asks for client certs is
 * refuse it, rather than silently accept every anonymous client on a vhost
 * the app believes is mTLS-protected.  lws_tls_server_vhost_backend_init()
 * refuses vhost creation, and lws_tls_server_accept() refuses the handshake
 * as a backstop.
 *
 * Supported here: server cert + key (ssl_cert_filepath /
 * ssl_private_key_filepath and the _mem forms).
 * Not supported here: LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT,
 * LWS_SERVER_OPTION_MBEDTLS_VERIFY_CLIENT_CERT_POST_HANDSHAKE,
 * client_ssl_ca_filepath for verifying client certs.
 */

/*
 * Parity with the openssl server / client ctxs (C-406): put the protocol
 * floor at TLS 1.2.  br_ssl_{client,server}_init_full() leave the engine
 * offering TLS 1.0 and 1.1, which RFC 8996 deprecates and which are a
 * downgrade target.
 *
 * OVERRIDE: BearSSL has no SSL_CTX_set_options(), so the same public info
 * members the openssl backend uses are honoured here directly, carried on the
 * ctx as .options_clear: .ssl_options_clear (server) /
 * .ssl_client_options_clear (client).
 *
 *  - SSL_OP_NO_TLSv1 in _clear   lowers the floor to TLS 1.0
 *  - SSL_OP_NO_TLSv1_1 in _clear lowers the floor to TLS 1.1
 *
 * There is no renegotiation half to this: BearSSL implements no
 * renegotiation at all, in either direction, so SSL_OP_NO_RENEGOTIATION is
 * already unconditionally in force here.  BearSSL also implements no TLS 1.3,
 * so BR_TLS12 is both floor and ceiling by default.
 */

void
lws_bearssl_engine_set_floor(br_ssl_engine_context *eng, long options_clear)
{
	unsigned long long oc = (unsigned long long)options_clear;
	uint16_t min = BR_TLS12;

	if (oc & (unsigned long long)SSL_OP_NO_TLSv1)
		min = BR_TLS10;
	else
		if (oc & (unsigned long long)SSL_OP_NO_TLSv1_1)
			min = BR_TLS11;

	br_ssl_engine_set_versions(eng, min, BR_TLS12);
}

int
lws_tls_bearssl_vh_wants_client_certs(struct lws_vhost *vh)
{
	return !!lws_check_opt(vh->options,
			LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT) ||
	       !!lws_check_opt(vh->options,
			LWS_SERVER_OPTION_MBEDTLS_VERIFY_CLIENT_CERT_POST_HANDSHAKE);
}

int
lws_tls_server_client_cert_verify_config(struct lws_vhost *vh)
{
	if (!lws_tls_bearssl_vh_wants_client_certs(vh))
		return 0;

	lwsl_err("%s: vh %s: BearSSL backend cannot verify client certs\n",
		 __func__, vh->name);

	return 1;
}
int lws_tls_vhost_cert_info(struct lws_vhost *vhost, enum lws_tls_cert_info type, union lws_tls_cert_info_results *buf, size_t len)
{
	struct lws_tls_ctx *ctx = vhost->tls.ssl_ctx;
	struct lws_x509_cert leaf;

	if (!ctx || !ctx->chain || !ctx->chain_len)
		return -1;

	/* the leaf is chain[0]; wrap its DER without copying it */
	leaf.der = ctx->chain[0].data;
	leaf.der_len = ctx->chain[0].data_len;

	return lws_x509_info(&leaf, type, buf, len);
}

struct dn_append_ctx {
	uint8_t *data;
	size_t len;
	size_t size;
	char failed;
};

static void
append_dn(void *ctx, const void *buf, size_t len)
{
	struct dn_append_ctx *dn_ctx = ctx;

	/*
	 * a chunk we could not store would leave a hole in the middle of the
	 * DN, ie, a trust anchor that silently matches nothing... once we
	 * have missed anything, the whole DN is useless
	 */

	if (dn_ctx->failed)
		return;

	if (dn_ctx->len + len > dn_ctx->size) {
		size_t new_size = dn_ctx->size ? dn_ctx->size * 2 : 128;
		while (dn_ctx->len + len > new_size)
			new_size *= 2;
		uint8_t *new_data = lws_realloc(dn_ctx->data, new_size, "ta_dn");
		if (!new_data) {
			dn_ctx->failed = 1;
			return;
		}
		dn_ctx->data = new_data;
		dn_ctx->size = new_size;
	}
	memcpy(dn_ctx->data + dn_ctx->len, buf, len);
	dn_ctx->len += len;
}

int lws_tls_client_vhost_extra_cert_mem(struct lws_vhost *vh, const uint8_t *der, size_t der_len) {
	br_x509_decoder_context dc;
	br_x509_pkey *pk;
	br_x509_trust_anchor ta;
	struct lws_tls_ctx *ctx = vh->tls.ssl_client_ctx;
	br_x509_trust_anchor *new_ta;
	struct dn_append_ctx dn_ctx;

	if (!ctx)
		return 1;

	memset(&dn_ctx, 0, sizeof(dn_ctx));
	br_x509_decoder_init(&dc, append_dn, &dn_ctx);
	br_x509_decoder_push(&dc, der, der_len);
	pk = br_x509_decoder_get_pkey(&dc);
	if (pk == NULL || dn_ctx.failed) {
		lwsl_err("%s: CA decoding failed (der_len %zu) (err %d)\n", __func__, der_len, br_x509_decoder_last_error(&dc));
		if (dn_ctx.data)
			lws_free(dn_ctx.data);
		return 1;
	}

	memset(&ta, 0, sizeof(ta));
	ta.flags = 0;
	ta.dn.data = dn_ctx.data;
	ta.dn.len = dn_ctx.len;
	if (br_x509_decoder_isCA(&dc)) {
		ta.flags |= BR_X509_TA_CA;
	}

	switch (pk->key_type) {
	case BR_KEYTYPE_RSA:
		ta.pkey.key_type = BR_KEYTYPE_RSA;
		ta.pkey.key.rsa.n = lws_malloc(pk->key.rsa.nlen, "bearssl ta rsa n");
		ta.pkey.key.rsa.e = lws_malloc(pk->key.rsa.elen, "bearssl ta rsa e");
		if (!ta.pkey.key.rsa.n || !ta.pkey.key.rsa.e)
			goto fail_ta;
		memcpy((void *)ta.pkey.key.rsa.n, pk->key.rsa.n, pk->key.rsa.nlen);
		ta.pkey.key.rsa.nlen = pk->key.rsa.nlen;
		memcpy((void *)ta.pkey.key.rsa.e, pk->key.rsa.e, pk->key.rsa.elen);
		ta.pkey.key.rsa.elen = pk->key.rsa.elen;
		break;
	case BR_KEYTYPE_EC:
		ta.pkey.key_type = BR_KEYTYPE_EC;
		ta.pkey.key.ec.curve = pk->key.ec.curve;
		ta.pkey.key.ec.q = lws_malloc(pk->key.ec.qlen, "bearssl ta ec q");
		if (!ta.pkey.key.ec.q)
			goto fail_ta;
		memcpy((void *)ta.pkey.key.ec.q, pk->key.ec.q, pk->key.ec.qlen);
		ta.pkey.key.ec.qlen = pk->key.ec.qlen;
		break;
	default:
		lwsl_err("%s: unsupported CA public key type\n", __func__);
		goto fail_ta;
	}

	new_ta = lws_realloc(ctx->trust_anchors, sizeof(br_x509_trust_anchor) * (ctx->num_trust_anchors + 1), "bearssl ta list");
	if (!new_ta)
		goto fail_ta;

	ctx->trust_anchors = new_ta;
	ctx->trust_anchors[ctx->num_trust_anchors++] = ta;

	return 0;

fail_ta:
	if (ta.dn.data) lws_free(ta.dn.data);
	if (ta.pkey.key_type == BR_KEYTYPE_RSA) {
		if (ta.pkey.key.rsa.n) lws_free((void *)ta.pkey.key.rsa.n);
		if (ta.pkey.key.rsa.e) lws_free((void *)ta.pkey.key.rsa.e);
	} else if (ta.pkey.key_type == BR_KEYTYPE_EC) {
		if (ta.pkey.key.ec.q) lws_free((void *)ta.pkey.key.ec.q);
	}
	return 1;
}

int lws_tls_peer_cert_info(struct lws *wsi, enum lws_tls_cert_info type, union lws_tls_cert_info_results *buf, size_t len)
{
	lws_tls_conn *conn;

	/*
	 * the tls session lives on the network wsi: an h2 / mux stream asking
	 * about its peer has none of its own
	 */
	wsi = lws_get_network_wsi(wsi);
	conn = wsi->io->tls.ssl;

	if (!conn)
		return -1;

	if (type == LWS_TLS_CERT_INFO_VERIFIED) {
		/* the result the wrapped validator recorded at end of chain */
		buf->verified = (unsigned int)(conn->peer_cert_verified & 1);

		return 0;
	}

	if (!conn->peer_cert)
		return -1;

	return lws_x509_info(conn->peer_cert, type, buf, len);
}

/*
 * Cert creation
 *
 * BearSSL has no certificate writer, so the DER is assembled here.  The key is
 * handed back as SEC1 (EC) or PKCS#1 (RSA) DER, the same as the other
 * backends, and a CA key may be any PEM that br_skey_decoder understands.
 */

/*
 * A bounded DER writer: a constructed element is opened at the current end,
 * its content appended, and closing it slides the content up to fit the
 * header in.  Any overflow latches .oom and the whole cert is abandoned.
 */

struct lws_br_der {
	uint8_t		*buf;
	size_t		len;
	size_t		max;
	char		oom;
};

static void
lws_br_der_raw(struct lws_br_der *d, const void *p, size_t n)
{
	if (!n) /* eg, NULL content, which memcpy() mustn't see */
		return;

	if (d->oom || n > d->max - d->len) {
		d->oom = 1;
		return;
	}

	memcpy(d->buf + d->len, p, n);
	d->len += n;
}

static size_t
lws_br_der_open(struct lws_br_der *d)
{
	return d->len;
}

static void
lws_br_der_close(struct lws_br_der *d, uint8_t tag, size_t start)
{
	size_t cl, hl = 2, n;

	if (d->oom)
		return;

	cl = d->len - start;
	if (cl >= 0x80)
		for (n = cl; n; n >>= 8)
			hl++;

	if (hl > d->max - d->len) {
		d->oom = 1;
		return;
	}

	memmove(d->buf + start + hl, d->buf + start, cl);
	d->buf[start] = tag;
	if (cl < 0x80)
		d->buf[start + 1] = (uint8_t)cl;
	else {
		d->buf[start + 1] = (uint8_t)(0x80 | (hl - 2));
		for (n = 0; n < hl - 2; n++)
			d->buf[start + hl - 1 - n] = (uint8_t)(cl >> (8 * n));
	}
	d->len += hl;
}

static void
lws_br_der_tlv(struct lws_br_der *d, uint8_t tag, const void *p, size_t n)
{
	size_t s = lws_br_der_open(d);

	lws_br_der_raw(d, p, n);
	lws_br_der_close(d, tag, s);
}

/* a big-endian unsigned magnitude as a minimal, positive DER INTEGER */

static void
lws_br_der_uint(struct lws_br_der *d, const uint8_t *p, size_t n)
{
	size_t s = lws_br_der_open(d);

	while (n > 1 && !*p) {
		p++;
		n--;
	}
	if (!n || *p & 0x80)
		lws_br_der_raw(d, "", 1);
	lws_br_der_raw(d, p, n);
	lws_br_der_close(d, 0x02, s);
}

/* Name: CN=san as a UTF8String */

static void
lws_br_der_name_cn(struct lws_br_der *d, const char *san)
{
	size_t s = lws_br_der_open(d), s1, s2;

	s1 = lws_br_der_open(d);
	s2 = lws_br_der_open(d);
	lws_br_der_tlv(d, 0x06, "\x55\x04\x03", 3);
	lws_br_der_tlv(d, 0x0c, san, strlen(san));
	lws_br_der_close(d, 0x30, s2);
	lws_br_der_close(d, 0x31, s1);
	lws_br_der_close(d, 0x30, s);
}

/* UTCTime through 2049, GeneralizedTime after, as RFC 5280 says */

static int
lws_br_der_time(struct lws_br_der *d, time_t t)
{
	struct tm *tm;
	char s[16];
	int n;
#if defined(LWS_HAVE_GMTIME_R)
	struct tm tm_s;

	tm = gmtime_r(&t, &tm_s);
#else
	tm = gmtime(&t);
#endif
	if (!tm || tm->tm_year + 1900 < 1950 || tm->tm_year + 1900 > 9999)
		return 1;

	if (tm->tm_year + 1900 < 2050)
		n = lws_snprintf(s, sizeof(s), "%02d%02d%02d%02d%02d%02dZ",
				 tm->tm_year % 100, tm->tm_mon + 1,
				 tm->tm_mday, tm->tm_hour, tm->tm_min,
				 tm->tm_sec);
	else
		n = lws_snprintf(s, sizeof(s), "%04d%02d%02d%02d%02d%02dZ",
				 tm->tm_year + 1900, tm->tm_mon + 1,
				 tm->tm_mday, tm->tm_hour, tm->tm_min,
				 tm->tm_sec);

	lws_br_der_tlv(d, tm->tm_year + 1900 < 2050 ? 0x17 : 0x18, s,
		       (size_t)n);

	return 0;
}

static void
lws_br_der_sigalg(struct lws_br_der *d, int key_type)
{
	size_t s = lws_br_der_open(d);

	if (key_type == BR_KEYTYPE_EC)
		/* ecdsa-with-SHA256, no parameters */
		lws_br_der_tlv(d, 0x06, "\x2a\x86\x48\xce\x3d\x04\x03\x02", 8);
	else {
		/* sha256WithRSAEncryption, NULL parameters */
		lws_br_der_tlv(d, 0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", 9);
		lws_br_der_tlv(d, 0x05, NULL, 0);
	}
	lws_br_der_close(d, 0x30, s);
}

/* starts an extension, the caller writes the value and calls _ext_end() */

static size_t
lws_br_der_ext_start(struct lws_br_der *d, const char *oid, int critical,
		     size_t *ostr)
{
	size_t s = lws_br_der_open(d);

	lws_br_der_tlv(d, 0x06, oid, 3); /* all id-ce-* here, 2.5.29.x */
	if (critical)
		lws_br_der_tlv(d, 0x01, "\xff", 1);
	*ostr = lws_br_der_open(d);

	return s;
}

static void
lws_br_der_ext_end(struct lws_br_der *d, size_t s, size_t ostr)
{
	lws_br_der_close(d, 0x04, ostr);
	lws_br_der_close(d, 0x30, s);
}

/* find the raw subject Name TLV in a cert's DER, for an issuer name */

static int
lws_br_x509_subject(const uint8_t *der, size_t der_len, const uint8_t **name,
		    size_t *name_len)
{
	const uint8_t *p = der, *end = der + der_len, *start;
	size_t l;
	int tag, n;

	/* Certificate, then tbsCertificate */
	if (lws_asn1_get_tlv(&p, end, &tag, &l) || tag != 0x30 ||
	    lws_asn1_get_tlv(&p, end, &tag, &l) || tag != 0x30)
		return 1;
	end = p + l;

	/* optional [0] version */
	if (p < end && *p == 0xa0) {
		if (lws_asn1_get_tlv(&p, end, &tag, &l))
			return 1;
		p += l;
	}

	/* serialNumber, signature, issuer, validity */
	for (n = 0; n < 4; n++) {
		if (lws_asn1_get_tlv(&p, end, &tag, &l))
			return 1;
		p += l;
	}

	start = p;
	if (lws_asn1_get_tlv(&p, end, &tag, &l) || tag != 0x30)
		return 1;

	*name = start;
	*name_len = lws_ptr_diff_size_t(p + l, start);

	return 0;
}

static const struct {
	const char	*name;
	const char	*oid;
	uint8_t		oid_len;
	int		curve;
} lws_br_cert_curves[] = {
	{ "P-256", "\x2a\x86\x48\xce\x3d\x03\x01\x07", 8, BR_EC_secp256r1 },
	{ "P-384", "\x2b\x81\x04\x00\x22", 5, BR_EC_secp384r1 },
	{ "P-521", "\x2b\x81\x04\x00\x23", 5, BR_EC_secp521r1 },
};

/* everything that holds key material, so it can be wiped in one go */

struct lws_br_cert_keys {
	br_ec_private_key	ec_sk;
	br_ec_public_key	ec_pk;
	br_rsa_private_key	rsa_sk;
	br_rsa_public_key	rsa_pk;
	uint8_t			ec_skbuf[BR_EC_KBUF_PRIV_MAX_SIZE];
	uint8_t			ec_pkbuf[BR_EC_KBUF_PUB_MAX_SIZE];
	uint8_t			rsa_skbuf[BR_RSA_KBUF_PRIV_SIZE(4096)];
	uint8_t			rsa_pkbuf[BR_RSA_KBUF_PUB_SIZE(4096)];
	uint8_t			rsa_d[512];
	size_t			rsa_dlen;
	br_skey_decoder_context	ca;
};

int
lws_x509_create_cert(struct lws_context *context,
		     uint8_t **cert_buf, size_t *cert_len,
		     uint8_t **key_buf, size_t *key_len,
		     const struct lws_x509_cert_gen_info *info)
{
	const br_rsa_private_key *sign_rsa = NULL;
	const br_ec_private_key *sign_ec = NULL;
	const br_ec_impl *ec = br_ec_get_default();
	const uint8_t *issuer = NULL;
	struct lws_br_cert_keys *k;
	struct lws_br_prng_ctx prng;
	struct lws_x509_cert *ca = NULL;
	struct lws_br_der d;
	size_t s, s1, s2, ostr, issuer_len = 0, n;
	uint8_t serial[8], hash[32], sig[512], *ca_der = NULL, ip[16];
	int curve = -1, sign_type, ipl = -1, ret = 1, bits;
	lws_filepos_t ca_der_len = 0;
	br_sha256_context sha;
	time_t now;

	/* the entropy for the key and serial comes from the context */
	if (!context || !info || !info->san || !*info->san ||
	    strlen(info->san) > 253 || /* the longest a DNS name can be */
	    (!info->ca_cert_pem != !info->ca_key_pem) ||
	    info->validity_days < 0 || info->validity_days > 100 * 366)
		return 1;

	bits = info->key_bits ? info->key_bits : 2048;
	if (info->curve_name) {
		for (n = 0; n < LWS_ARRAY_SIZE(lws_br_cert_curves); n++)
			if (!strcmp(info->curve_name, lws_br_cert_curves[n].name))
				curve = (int)n;
		if (curve < 0) {
			lwsl_err("%s: unknown curve %s\n", __func__,
				 info->curve_name);
			return 1;
		}
	} else if (bits < 1024 || bits > 4096) {
		lwsl_err("%s: RSA %d bits unsupported\n", __func__, bits);
		return 1;
	}

	memset(&d, 0, sizeof(d));
	k = lws_zalloc(sizeof(*k), __func__);
	d.max = 4096; /* far larger than an RSA-4096 cert */
	d.buf = lws_malloc(d.max, __func__);
	if (!k || !d.buf)
		goto bail;

	/* Our key */

	lws_br_prng_ctx_init(&prng, context);
	if (curve >= 0) {
		if (!br_ec_keygen(&prng.vtable, ec, &k->ec_sk, k->ec_skbuf,
				  lws_br_cert_curves[curve].curve) ||
		    prng.failed ||
		    !br_ec_compute_pub(ec, &k->ec_pk, k->ec_pkbuf, &k->ec_sk))
			goto bail_keygen;
		sign_ec = &k->ec_sk;
		sign_type = BR_KEYTYPE_EC;
	} else {
		if (!br_rsa_keygen_get_default()(&prng.vtable, &k->rsa_sk,
					k->rsa_skbuf, &k->rsa_pk, k->rsa_pkbuf,
					(unsigned int)bits, 65537) ||
		    prng.failed)
			goto bail_keygen;
		k->rsa_dlen = br_rsa_compute_privexp_get_default()(k->rsa_d,
							&k->rsa_sk, 65537);
		if (!k->rsa_dlen)
			goto bail_keygen;
		sign_rsa = &k->rsa_sk;
		sign_type = BR_KEYTYPE_RSA;
	}

	/* The CA's subject and key, if it's not self-signed */

	if (info->ca_cert_pem) {
		if (lws_x509_create(&ca) ||
		    lws_x509_parse_from_pem(ca, info->ca_cert_pem,
					    strlen(info->ca_cert_pem) + 1) ||
		    lws_br_x509_subject(ca->der, ca->der_len, &issuer,
					&issuer_len)) {
			lwsl_err("%s: unable to parse CA cert\n", __func__);
			goto bail;
		}

		if (lws_tls_alloc_pem_to_der_file(context, NULL,
					info->ca_key_pem,
					(lws_filepos_t)strlen(info->ca_key_pem) + 1,
					&ca_der, &ca_der_len))
			goto bail_ca_key;
		br_skey_decoder_init(&k->ca);
		br_skey_decoder_push(&k->ca, ca_der, (size_t)ca_der_len);
		if (br_skey_decoder_last_error(&k->ca))
			goto bail_ca_key;

		sign_type = br_skey_decoder_key_type(&k->ca);
		sign_rsa = br_skey_decoder_get_rsa(&k->ca);
		sign_ec = br_skey_decoder_get_ec(&k->ca);
		if (!sign_rsa && !sign_ec)
			goto bail_ca_key;
	}

	if (lws_get_random(context, serial, sizeof(serial)) != sizeof(serial))
		goto bail;
	/* positive, and the top byte nonzero so it stays minimal DER */
	serial[0] = (uint8_t)((serial[0] & 0x7f) | 0x40);

	/* tbsCertificate */

	s = lws_br_der_open(&d);

	s1 = lws_br_der_open(&d);
	lws_br_der_tlv(&d, 0x02, "\x02", 1); /* v3 */
	lws_br_der_close(&d, 0xa0, s1);

	lws_br_der_uint(&d, serial, sizeof(serial));
	lws_br_der_sigalg(&d, sign_type);

	if (issuer)
		lws_br_der_raw(&d, issuer, issuer_len);
	else
		lws_br_der_name_cn(&d, info->san);

	/* valid from a day ago, so a peer's clock skew doesn't refuse it */
	now = time(NULL);
	s1 = lws_br_der_open(&d);
	if (lws_br_der_time(&d, now - 86400) ||
	    lws_br_der_time(&d, now + (time_t)(info->validity_days ?
				info->validity_days : 365) * 86400))
		goto bail;
	lws_br_der_close(&d, 0x30, s1);

	lws_br_der_name_cn(&d, info->san);

	/* subjectPublicKeyInfo */

	s1 = lws_br_der_open(&d);
	s2 = lws_br_der_open(&d);
	if (curve >= 0) {
		lws_br_der_tlv(&d, 0x06, "\x2a\x86\x48\xce\x3d\x02\x01", 7);
		lws_br_der_tlv(&d, 0x06, lws_br_cert_curves[curve].oid,
			       lws_br_cert_curves[curve].oid_len);
		lws_br_der_close(&d, 0x30, s2);
		s2 = lws_br_der_open(&d);
		lws_br_der_raw(&d, "", 1); /* no unused bits */
		lws_br_der_raw(&d, k->ec_pk.q, k->ec_pk.qlen);
		lws_br_der_close(&d, 0x03, s2);
	} else {
		lws_br_der_tlv(&d, 0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
			       9);
		lws_br_der_tlv(&d, 0x05, NULL, 0);
		lws_br_der_close(&d, 0x30, s2);
		s2 = lws_br_der_open(&d);
		lws_br_der_raw(&d, "", 1); /* no unused bits */
		n = lws_br_der_open(&d);
		lws_br_der_uint(&d, k->rsa_pk.n, k->rsa_pk.nlen);
		lws_br_der_uint(&d, k->rsa_pk.e, k->rsa_pk.elen);
		lws_br_der_close(&d, 0x30, n);
		lws_br_der_close(&d, 0x03, s2);
	}
	lws_br_der_close(&d, 0x30, s1);

	/* extensions */

	s1 = lws_br_der_open(&d);
	s2 = lws_br_der_open(&d);

	n = lws_br_der_ext_start(&d, "\x55\x1d\x13", 1, &ostr);
	if (info->is_ca)
		lws_br_der_tlv(&d, 0x30, "\x01\x01\xff", 3); /* cA TRUE */
	else
		lws_br_der_tlv(&d, 0x30, NULL, 0); /* cA FALSE is the default */
	lws_br_der_ext_end(&d, n, ostr);

	n = lws_br_der_ext_start(&d, "\x55\x1d\x0f", 1, &ostr);
	if (info->is_ca) /* keyCertSign, cRLSign */
		lws_br_der_tlv(&d, 0x03, "\x01\x06", 2);
	else /* digitalSignature, keyEncipherment */
		lws_br_der_tlv(&d, 0x03, "\x05\xa0", 2);
	lws_br_der_ext_end(&d, n, ostr);

	if (!info->is_ca) {
		size_t e;

		n = lws_br_der_ext_start(&d, "\x55\x1d\x25", 0, &ostr);
		e = lws_br_der_open(&d);
		/* a server cert is also usable as a client cert, as on openssl */
		if (info->is_server)
			lws_br_der_tlv(&d, 0x06, "\x2b\x06\x01\x05\x05\x07\x03\x01",
				       8);
		lws_br_der_tlv(&d, 0x06, "\x2b\x06\x01\x05\x05\x07\x03\x02", 8);
		lws_br_der_close(&d, 0x30, e);
		lws_br_der_ext_end(&d, n, ostr);
	}

	if (info->is_server) {
		size_t e;

		n = lws_br_der_ext_start(&d, "\x55\x1d\x11", 0, &ostr);
		e = lws_br_der_open(&d);
#if defined(LWS_WITH_NETWORK)
		ipl = lws_parse_numeric_address(info->san, ip, sizeof(ip));
#endif
		if (ipl == 4 || ipl == 16) /* [7] iPAddress */
			lws_br_der_tlv(&d, 0x87, ip, (size_t)ipl);
		else /* [2] dNSName */
			lws_br_der_tlv(&d, 0x82, info->san, strlen(info->san));
		lws_br_der_close(&d, 0x30, e);
		lws_br_der_ext_end(&d, n, ostr);
	}

	lws_br_der_close(&d, 0x30, s2);
	lws_br_der_close(&d, 0xa3, s1);

	lws_br_der_close(&d, 0x30, s); /* end of tbsCertificate */
	if (d.oom)
		goto bail_oom;

	/* sign the tbsCertificate */

	br_sha256_init(&sha);
	br_sha256_update(&sha, d.buf + s, d.len - s);
	br_sha256_out(&sha, hash);

	if (sign_type == BR_KEYTYPE_EC) {
		n = br_ecdsa_sign_asn1_get_default()(ec, &br_sha256_vtable,
						     hash, sign_ec, sig);
		if (!n)
			goto bail_sign;
	} else {
		n = (sign_rsa->n_bitlen + 7) / 8;
		if (n > sizeof(sig) ||
		    !br_rsa_pkcs1_sign_get_default()(BR_HASH_OID_SHA256, hash,
						     sizeof(hash), sign_rsa,
						     sig))
			goto bail_sign;
	}

	lws_br_der_sigalg(&d, sign_type);
	s1 = lws_br_der_open(&d);
	lws_br_der_raw(&d, "", 1); /* no unused bits */
	lws_br_der_raw(&d, sig, n);
	lws_br_der_close(&d, 0x03, s1);
	lws_br_der_close(&d, 0x30, s); /* the whole Certificate */
	if (d.oom)
		goto bail_oom;

	/* hand back the cert and our private key, for free() */

	if (curve >= 0)
		n = br_encode_ec_raw_der(NULL, &k->ec_sk, &k->ec_pk);
	else
		n = br_encode_rsa_raw_der(NULL, &k->rsa_sk, &k->rsa_pk,
					  k->rsa_d, k->rsa_dlen);
	if (!n)
		goto bail;

	*key_buf = malloc(n);
	*cert_buf = malloc(d.len);
	if (!*key_buf || !*cert_buf) {
		free(*key_buf);
		free(*cert_buf);
		*key_buf = *cert_buf = NULL;
		goto bail;
	}

	if (curve >= 0)
		*key_len = br_encode_ec_raw_der(*key_buf, &k->ec_sk, &k->ec_pk);
	else
		*key_len = br_encode_rsa_raw_der(*key_buf, &k->rsa_sk,
						 &k->rsa_pk, k->rsa_d,
						 k->rsa_dlen);
	memcpy(*cert_buf, d.buf, d.len);
	*cert_len = d.len;

	ret = 0;
	goto bail;

bail_keygen:
	lwsl_err("%s: key generation failed\n", __func__);
	goto bail;
bail_ca_key:
	lwsl_err("%s: unable to parse CA key\n", __func__);
	goto bail;
bail_oom:
	lwsl_err("%s: cert too large\n", __func__);
	goto bail;
bail_sign:
	lwsl_err("%s: signing failed\n", __func__);

bail:
	lws_x509_destroy(&ca);
	if (ca_der) {
		lws_explicit_bzero(ca_der, (size_t)ca_der_len);
		lws_free(ca_der);
	}
	if (k) {
		lws_explicit_bzero(k, sizeof(*k));
		lws_free(k);
	}
	lws_free(d.buf);

	return ret;
}

int
lws_x509_create_self_signed(struct lws_context *context,
			    uint8_t **cert_buf, size_t *cert_len,
			    uint8_t **key_buf, size_t *key_len,
			    const char *san, int key_bits)
{
	struct lws_x509_cert_gen_info info;

	memset(&info, 0, sizeof(info));
	info.san = san ? san : "localhost";
	info.key_bits = key_bits;
	info.is_server = 1;

	return lws_x509_create_cert(context, cert_buf, cert_len, key_buf,
				    key_len, &info);
}

int lws_x509_verify(struct lws_x509_cert *x509, struct lws_x509_cert *trusted, const char *common_name) {
	br_x509_minimal_context mc;
	br_x509_trust_anchor ta;
	br_x509_decoder_context dc;
	br_x509_pkey *pk;
	struct dn_append_ctx dn_ctx;
	int err;

	memset(&dn_ctx, 0, sizeof(dn_ctx));
	br_x509_decoder_init(&dc, append_dn, &dn_ctx);
	br_x509_decoder_push(&dc, trusted->der, trusted->der_len);
	pk = br_x509_decoder_get_pkey(&dc);
	if (!pk || dn_ctx.failed) {
		if (dn_ctx.data) lws_free(dn_ctx.data);
		return -1;
	}

	memset(&ta, 0, sizeof(ta));
	ta.flags = 0;
	ta.dn.data = dn_ctx.data;
	ta.dn.len = dn_ctx.len;
	if (br_x509_decoder_isCA(&dc)) {
		ta.flags |= BR_X509_TA_CA;
	}

	switch (pk->key_type) {
	case BR_KEYTYPE_RSA:
		ta.pkey.key_type = BR_KEYTYPE_RSA;
		ta.pkey.key.rsa.n = pk->key.rsa.n;
		ta.pkey.key.rsa.nlen = pk->key.rsa.nlen;
		ta.pkey.key.rsa.e = pk->key.rsa.e;
		ta.pkey.key.rsa.elen = pk->key.rsa.elen;
		break;
	case BR_KEYTYPE_EC:
		ta.pkey.key_type = BR_KEYTYPE_EC;
		ta.pkey.key.ec.curve = pk->key.ec.curve;
		ta.pkey.key.ec.q = pk->key.ec.q;
		ta.pkey.key.ec.qlen = pk->key.ec.qlen;
		break;
	default:
		if (dn_ctx.data) lws_free(dn_ctx.data);
		return -1;
	}

	br_x509_minimal_init(&mc, &br_sha256_vtable, &ta, 1);
	br_x509_minimal_set_rsa(&mc, br_rsa_pkcs1_vrfy_get_default());
	br_x509_minimal_set_ecdsa(&mc, br_ec_get_default(), br_ecdsa_vrfy_asn1_get_default());

	br_x509_minimal_set_hash(&mc, br_sha256_ID, &br_sha256_vtable);
	br_x509_minimal_set_hash(&mc, br_sha384_ID, &br_sha384_vtable);
	br_x509_minimal_set_hash(&mc, br_sha512_ID, &br_sha512_vtable);
	br_x509_minimal_set_hash(&mc, br_sha1_ID, &br_sha1_vtable);

	if (common_name) {
		static const unsigned char OID_CN[] = { 3, 0x55, 0x04, 0x03 };
		br_name_element name_elts[1];
		char name_buf[256];

		name_elts[0].oid = OID_CN;
		name_elts[0].buf = name_buf;
		name_elts[0].len = sizeof(name_buf);
		name_elts[0].status = 0;

		br_x509_minimal_set_name_elements(&mc, name_elts, 1);
		mc.vtable->start_chain(&mc.vtable, common_name);
		mc.vtable->start_cert(&mc.vtable, (uint32_t)x509->der_len);
		mc.vtable->append(&mc.vtable, x509->der, x509->der_len);
		mc.vtable->end_cert(&mc.vtable);
		err = (int)mc.vtable->end_chain(&mc.vtable);
	} else {
		mc.vtable->start_chain(&mc.vtable, NULL);
		mc.vtable->start_cert(&mc.vtable, (uint32_t)x509->der_len);
		mc.vtable->append(&mc.vtable, x509->der, x509->der_len);
		mc.vtable->end_cert(&mc.vtable);
		err = (int)mc.vtable->end_chain(&mc.vtable);
	}

	if (dn_ctx.data) lws_free(dn_ctx.data);

	if (err == 0 || err == BR_ERR_X509_OK)
		return 0;

	return -1;
}
