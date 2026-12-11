/*
 * libwebsockets - libFuzzer target for the DHT RPC-over-data message parser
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
 *
 * dht_deliver() hands each datagram a DHT peer sends straight to
 * lws_dht_msg_parse(), and the dnssec and object-store plugins compose the
 * hash it yields into filesystem paths.  Domain names also come off the
 * wire inside payloads (eg, the $ORIGIN of a zone a PUT carries) and are
 * only trusted as path and query names once lws_dht_valid_domain_name()
 * accepts them.
 *
 * Input layout: the input is the datagram,
 *
 *   <verb> <hash> <offset> <len>[ <payload>]
 *
 * passed as dht_deliver() passes it: not NUL-terminated and not copied, so
 * a read past its end is an ASan finding.
 *
 * Over and above what ASan and UBSan see, a datagram that parses must give:
 *
 *  - a NUL-terminated verb inside its field
 *  - a hash of 2 - LWS_GENHASH_LARGEST * 2 lowercase hex chars, the shape
 *    lws_dht_msg_parse() documents, since it becomes a path component
 *  - a payload that lies inside the datagram and runs to its end
 *  - the same fields again, when lws_dht_msg_gen() writes them back out and
 *    they are parsed a second time
 *
 * and a payload lws_dht_valid_domain_name() accepts, taken as a name, must
 * have the shape it documents: no path separator, no empty label (so no "." or ".."
 * component), labels of at most 63 chars and at most 253 in all.
 */

#include <libwebsockets.h>
#include <string.h>

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	if (!getenv("LWS_FUZZ_VERBOSE"))
		lws_set_log_level(0, NULL);

	return 0;
}

static int
is_lower_hex(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static int
is_domain_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '_';
}

/* what lws_dht_valid_domain_name() promises about a name it accepts */

static void
check_domain(const char *d)
{
	size_t len = strlen(d), i, label = 0;

	if (!len || len > 253)
		__builtin_trap();

	for (i = 0; i < len; i++) {
		if (d[i] == '.') {
			if (!label)
				__builtin_trap();
			label = 0;
			continue;
		}
		if (!is_domain_char(d[i]) || ++label > 63)
			__builtin_trap();
	}

	/* only one trailing root dot may leave the last label empty */
	if (!label && (len < 2 || d[len - 2] == '.'))
		__builtin_trap();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const char *in = (const char *)data;
	struct lws_dht_msg msg, msg2;
	char regen[256], dom[256];
	size_t hl, i;
	int n;

	if (lws_dht_msg_parse(in, size, &msg))
		return 0;

	if (!msg.verb[0] || strnlen(msg.verb, sizeof(msg.verb)) >=
							sizeof(msg.verb))
		__builtin_trap();

	hl = strnlen(msg.hash, sizeof(msg.hash));
	if (hl < 2 || hl >= sizeof(msg.hash))
		__builtin_trap();
	for (i = 0; i < hl; i++)
		if (!is_lower_hex(msg.hash[i]))
			__builtin_trap();

	if (msg.payload) {
		const char *p = (const char *)msg.payload;

		if (!msg.payload_len || p <= in || p >= in + size ||
		    msg.payload_len != (size_t)((in + size) - p))
			__builtin_trap();
	} else
		if (msg.payload_len)
			__builtin_trap();

	/* what the generator writes for these fields parses back to them */

	n = lws_dht_msg_gen(regen, sizeof(regen), msg.verb, msg.hash,
			    msg.offset, msg.len);
	if (n <= 0 || (size_t)n >= sizeof(regen) ||
	    lws_dht_msg_parse(regen, (size_t)n, &msg2) ||
	    strcmp(msg.verb, msg2.verb) || strcmp(msg.hash, msg2.hash) ||
	    msg.offset != msg2.offset || msg.len != msg2.len ||
	    msg2.payload || msg2.payload_len)
		__builtin_trap();

	/*
	 * Payload bytes are where names a peer chose arrive: take them as a
	 * string the way a consumer does, and hold the validator to what it
	 * documents.
	 */

	if (msg.payload_len && msg.payload_len < sizeof(dom)) {
		memcpy(dom, msg.payload, msg.payload_len);
		dom[msg.payload_len] = '\0';

		if (lws_dht_valid_domain_name(dom))
			check_domain(dom);
	}

	return 0;
}
