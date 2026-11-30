/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2021 Andy Green <andy@warmcat.com>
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
#include "private-lib-async-dns.h"


/* updates *dest, returns chars used from ls directly, else -1 for fail */

int
lws_adns_parse_label(const uint8_t *pkt, int len, const uint8_t *ls, int budget,
		     char **dest, size_t dl)
{
	const uint8_t *e = pkt + len, *ols = ls;
	char pointer = 0;
	int n, readsize = 0, consumed = -1;
	uint8_t ll;

	if (len < DHO_SIZEOF || len > LWS_ADNS_MAX_PAYLOAD)
		return -1;

	if (budget < 1)
		return 0;

	/* caller must catch end of labels, but might have passed us root */
	if (!*ls) {
		if (dl < 2)
			return -1;
		(*dest)[0] = '.';
		(*dest)[1] = '\0';
		*dest += 1;
		return 1;
	}

	do {
		if (ls >= e)
			return -1;

		if (((*ls) & 0xc0) == 0xc0) {
			/*
			 * a pointer is two bytes, and both must be in the
			 * packet: budget is from where the name started, so it
			 * can't tell us that after labels we already walked
			 */
			if (budget < 2 || lws_ptr_diff(e, ls) < 2)
				return -1;
			/* pointer into message pkt to name to actually use */
			n = lws_ser_ru16be(ls) & 0x3fff;
		       if (n < DHO_SIZEOF || n >= LWS_ADNS_MAX_PAYLOAD || n >= len) {
				lwsl_notice("%s: illegal name pointer\n", __func__);

				return -1;
			}

			/* dereference the label pointer */

			/*
			 * If this is the first pointer we encountered, the consumption
			 * of the input from the caller's perspective ends here (plus
			 * the 2-byte pointer).
			 */
			if (consumed == -1)
				consumed = lws_ptr_diff(ls, ols) + 2;

			ls = pkt + n;

			/* are we being fuzzed or messed with? */
			if (((*ls) & 0xc0) == 0xc0) {
				/* ... pointer to pointer is unreasonable */
				lwsl_notice("%s: label ptr to ptr invalid\n", __func__);

				return -1;
			} /* loops of pointers are not allowed, but ptr->label->ptr is */
			pointer = 1;
		}

		if (ls >= e)
			return -1;

		ll = *ls++;
		if (ll > 63 || ls + ll + 1 > e) {
			lwsl_notice("%s: label len invalid, %d vs %d\n", __func__,
				    lws_ptr_diff((ls + ll + 1), pkt), lws_ptr_diff(e, pkt));

			return -1;
		}

		/*
		 * If we are following a pointer, ls is not linearly related to ols any
		 * more.  So we can't check it against the budget from ols.
		 *
		 * We already checked that the new ls and the label length are within
		 * the packet boundaries (e).
		 */

		if (!pointer && ll > lws_ptr_diff_size_t(ls, ols) + (size_t)budget) {
			lwsl_notice("%s: label too long %d vs %d (rem budget %d)\n",
					__func__, ll, budget,
					(int)(lws_ptr_diff_size_t(ls, ols) + (size_t)budget));

			return -1;
		}

		if ((unsigned int)(ll + 2 + readsize) > dl) {
			lwsl_notice("%s: qname too large\n", __func__);

			return -1;
		}

		/* copy the label content into place */

		memcpy(*dest, ls, ll);
		(*dest)[ll] = '.';
		(*dest)[ll + 1] = '\0';
		*dest += ll + 1;
		ls += ll;
		readsize += ll + 1;

		if (pointer && !*ls) {
			/*
			 * special fun rule... if whole qname was a pointer label,
			 * it has no 00 terminator afterwards
			 */

			return consumed;
		}
	} while (*ls);

	ls++;

	/*
	 * If we didn't use a pointer, consumed is still -1, and we return
	 * the linear consumption
	 */
	return lws_ptr_diff(ls, ols);
}


/* locally query the response packet */

struct label_stack {
	char name[DNS_MAX + 10];
	const uint8_t *p;
};

/*
 * Compare two decoded DNS names, case-insensitively as required by RFC 4343,
 * and tolerating the trailing '.' that lws_adns_parse_label() appends, on
 * either or both sides.
 *
 * Returns 0 if they are the same name.
 */

static int
lws_adns_name_cmp(const char *a, const char *b)
{
	size_t al = strlen(a), bl = strlen(b);

	if (al && a[al - 1] == '.')
		al--;
	if (bl && b[bl - 1] == '.')
		bl--;

	if (al != bl)
		return 1;

	/*
	 * Both empty after stripping the trailing dot: this is the root name,
	 * which we asked for as "" or "." and which comes back from the wire
	 * as "."... those are the same name, eg, the root DNSKEY query used
	 * to anchor DNSSEC validation must be able to match its own response
	 */
	if (!al)
		return 0;

	return strncasecmp(a, b, al);
}

/*
 * Does the question section of the response \p pkt differ from the question
 * we asked: \p name, type \p qtype, class IN?  The response must have
 * exactly one question, which the caller has checked.
 *
 * Returns 0 if it is our question.
 */

static int
lws_adns_question_mismatch(const uint8_t *pkt, size_t len, const char *name,
			   uint16_t qtype)
{
	const uint8_t *p = pkt + DHO_SIZEOF, *e = pkt + len;
	char qn[DNS_MAX + 10], *sp = qn;
	int n;

	qn[0] = '\0';
	n = lws_adns_parse_label(pkt, (int)len, p, lws_ptr_diff(e, p), &sp,
				 sizeof(qn));
	if (n <= 0 || lws_ptr_diff(e, p) < n + 4)
		return 1;

	p += n;

	return lws_adns_name_cmp(qn, name) ||
	       lws_ser_ru16be(p) != qtype ||
	       lws_ser_ru16be(p + 2) != 1; /* IN */
}

/*
 * Walk the response packet, calling back to the user-provided callback for each
 * A (and AAAA if LWS_IPV6=1) record with a matching name found in there.
 *
 * Able to recurse using an explicit non-CPU stack to resolve CNAME usages
 *
 * A query that validates doesn't follow a CNAME inside the packet: the
 * target's records are signed, if at all, by the target's zone, and would be
 * taken on the strength of a CNAME nothing checked.  Only the queried name's
 * own records are walked, and a CNAME of the queried name is reported to the
 * caller as one to chase, like one whose target isn't in the packet.
 *
 * If \p cname is not NULL, it is a DNS_MAX buffer, and when the answer is a
 * CNAME whose resolution we have to ask for separately, the target is copied
 * there and we return 2.
 *
 * Records of the type that was asked for are passed to \p cb whatever the
 * type, as well as the address, CNAME and DNSSEC-related ones we use.
 *
 * Return -1: unexpectedly failed
 *         0: found
 *         1: didn't find anything matching
 *         2: a CNAME has to be chased, the target is in \p cname
 */

int
lws_adns_iterate(lws_adns_q_t *q, const uint8_t *pkt, int len,
		 const char *expname, lws_async_dns_find_t cb, void *opaque,
		 char *cname)
{
	int follow = 1;

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	follow = !lws_adns_q_validates(q);
#endif

	return lws_adns_iterate_type(q->qtype, follow, pkt, len, expname, cb,
				     opaque, cname);
}

/*
 * The same, for a response to a question for \p qtype that is not one of our
 * queries: \p follow says whether a CNAME of the name is followed inside the
 * packet
 */

int
lws_adns_iterate_type(uint16_t qtype, int follow, const uint8_t *pkt, int len,
		      const char *expname, lws_async_dns_find_t cb,
		      void *opaque, char *cname)
{
	uint16_t rrtype, rrpaylen, expqtype, expqtype2;
	const uint8_t *e = pkt + len, *p, *pay;
	int n = 0, m, stp = 0, ansc, found = 0, cname_seen = 0;
	char rrname[DNS_MAX + 10];
	struct label_stack stack[8];
	char *sp, inq;
	uint32_t ttl;

	if (len < DHO_SIZEOF || len > LWS_ADNS_MAX_PAYLOAD)
		return -1;

	/*
	 * stack[0].name holds the name we are looking for and is never used as
	 * decode scratch... each RR's owner name is decoded into rrname and
	 * compared against the name at the current stack level (which is the
	 * queried name at level 0, or the CNAME target we are following).
	 */

	lws_strncpy(stack[0].name, expname, sizeof(stack[0].name));

	if (qtype == LWS_ADNS_RECORD_A || qtype == LWS_ADNS_RECORD_AAAA) {
		/*
		 * An address lookup is issued as two queries, one for A and one
		 * for AAAA, each with its own tid; our caller already matched
		 * the response's tid and question to one of them.  So accept
		 * either type in the question echo here... which of the pair it
		 * is does not change how we treat the response, and the type of
		 * each RR we actually consume is validated separately below.
		 */
		expqtype = LWS_ADNS_RECORD_A;
		expqtype2 = LWS_ADNS_RECORD_AAAA;
	} else
		expqtype = expqtype2 = qtype;

	do {
		int restart = 0;
	ansc = lws_ser_ru16be(pkt + DHO_NANSWERS) + lws_ser_ru16be(pkt + DHO_NAUTH);
	p = pkt + DHO_SIZEOF;
	inq = 1;

	/*
	 * The response also includes the query... and we have to parse it
	 * so we can understand we reached the response... there's a QNAME
	 * made up of labels and then 2 x 16-bit fields, for query type and
	 * query class
	 */


	while (p < e && (inq || ansc)) {

		if (!inq)
			ansc--;

		/*
		 * First is the name the query applies to... two main
		 * formats can appear here, one is a pointer to
		 * elsewhere in the message, the other separately
		 * provides len / data for each dotted "label", so for
		 * "warmcat.com" warmcat and com are given each with a
		 * prepended length byte.  Any of those may be a pointer
		 * to somewhere else in the packet :-/
		 *
		 * Paranoia is appropriate since the name length must be
		 * parsed out before the rest of the RR can be used and
		 * we can be attacked with absolutely any crafted
		 * content easily via UDP.
		 *
		 * So parse the name and additionally confirm it matches
		 * what the query the TID belongs to actually asked for.
		 */

		sp = rrname;

		/* while we have more labels */

		n = lws_adns_parse_label(pkt, len, p, lws_ptr_diff(e, p), &sp,
					 sizeof(rrname));
		if (n < 0)
			return -1;

		p += n;

		/*
		 * The question ends with its type and class, an RR with its
		 * type, class, ttl and RDATA length: a reply that is only the
		 * question, eg, REFUSED, ends exactly at the end of the first
		 */

		if (p + (inq ? 4 : 10) > e)
			return -1;

		/*
		 * p is now just after the decoded RR name, pointing at: type
		 *
		 * We sent class = 1 = IN query... response must match
		 */

		if (lws_ser_ru16be(&p[2]) != 1) {
			lwsl_err("%s: non-IN response 0x%x\n", __func__,
						lws_ser_ru16be(&p[2]));

			return -1;
		}

		if (inq) {
			/*
			 * The question section must be echoing the question we
			 * actually asked... if it isn't, this is not a response
			 * to our query whatever tid it arrived with.
			 */

			if (lws_adns_name_cmp(rrname, stack[0].name)) {
				lwsl_notice("%s: question name '%s' != '%s'\n",
					    __func__, rrname, stack[0].name);

				return -1;
			}

			if (lws_ser_ru16be(&p[0]) != expqtype &&
			    lws_ser_ru16be(&p[0]) != expqtype2) {
				lwsl_notice("%s: question type 0x%x unexpected\n",
					    __func__, lws_ser_ru16be(&p[0]));

				return -1;
			}

			lwsl_debug("%s: reached end of inq\n", __func__);
			inq = 0;
			p += 4;
			continue;
		}

		/* carefully validate the claimed RR payload length */

		rrpaylen = lws_ser_ru16be(&p[8]);
		if (rrpaylen > len || p + 10 + rrpaylen > e) { /* it may be == e */
			lwsl_notice("%s: invalid RR data length\n", __func__);

			return -1;
		}

		ttl = lws_ser_ru32be(&p[4]);
		rrtype = lws_ser_ru16be(&p[0]);
		p += 10; /* point to the payload */
		pay = p;

		/*
		 * This RR only concerns us if its owner name is the name we
		 * are currently looking for, ie, the queried name, or the
		 * target of a CNAME we are following.
		 */

		if (lws_adns_name_cmp(rrname, stack[stp].name)) {
			lwsl_info("%s: skipping %s vs %s\n", __func__,
				  rrname, stack[stp].name);
			goto skip;
		}

		/*
		 * It's something we could be interested in...
		 *
		 * We can skip RRs we don't understand.  But we need to deal
		 * with at least these and their payloads:
		 *
		 *    A:      4: ipv4 address
		 *    AAAA:  16: ipv6 address (if asked for AAAA)
		 *    CNAME:  ?: labelized name
		 *
		 * If we hit a CNAME we need to try to dereference it with
		 * stuff that is in the same response packet and judge it
		 * from that, without losing our place here.  CNAMEs may
		 * point to CNAMEs to whatever depth we're willing to handle.
		 */

		switch (rrtype) {

		case LWS_ADNS_RECORD_AAAA:
			if (rrpaylen != 16) {
				lwsl_err("%s: unexpected rrpaylen\n", __func__);
				return -1;
			}
#if defined(LWS_WITH_IPV6)
			goto do_cb;
#else
			break;
#endif

		case LWS_ADNS_RECORD_A:
			if (rrpaylen != 4) {
				lwsl_err("%s: unexpected rrpaylen4\n", __func__);

				return -1;
			}
#if defined(LWS_WITH_IPV6)
do_cb:
#endif
			cb(rrname, opaque, ttl, rrtype, rrpaylen, p);
			found++;
			break;

		case LWS_ADNS_RECORD_CNAME:
			if (rrpaylen == 0) {
				lwsl_notice("%s: CNAME with empty RDATA, skipping\n", __func__);
				goto skip;
			}
			/*
			 * The name the CNAME refers to MAY itself be
			 * included elsewhere in the response packet.
			 *
			 * So switch tack, stack where to resume from and
			 * search for the decoded CNAME label name definition
			 * instead.
			 *
			 * First decode the CNAME label payload into the next
			 * stack level buffer for it.
			 */

			if (!follow && cname_seen) {
				/* RFC 2181 10.1: a name has only one CNAME */
				lwsl_notice("%s: more than one CNAME\n",
					    __func__);

				return -1;
			}

			if (stp + 1 == (int)LWS_ARRAY_SIZE(stack)) {
				lwsl_notice("%s: CNAMEs too deep\n", __func__);

				return -1;
			}
			sp = stack[stp + 1].name;
			/* get the cname alias */
			n = lws_adns_parse_label(pkt, len, p, rrpaylen, &sp,
						 sizeof(stack[stp + 1].name));
			/* includes case name won't fit */
			if (n < 0)
				return -1;

			/*
			 * The stack name buffer is bigger than a legal DNS
			 * name, and if we end up chasing this CNAME we will
			 * write it over the query name behind q, which is a
			 * DNS_MAX region... so hold the target to the same
			 * length limit lws_async_dns_query() applies to a
			 * name we were asked for in the first place.
			 */

			m = (int)strlen(stack[stp + 1].name);
			if (m && stack[stp + 1].name[m - 1] == '.')
				m--;
			if (m >= DNS_MAX - 1) {
				lwsl_notice("%s: CNAME target too long\n",
					    __func__);

				return -1;
			}

			if (!follow) {
				/*
				 * Validating: note where the queried name
				 * points, but look no further in this packet.
				 * The CNAME is itself an RRset that has to be
				 * validated before we act on it, so it's
				 * passed to the callback like the others.
				 */
				cb(rrname, opaque, ttl, rrtype, rrpaylen, p);
				cname_seen = 1;
				goto skip; /* p is still at the RDATA */
			}

			stp++;
			p += n;

			if (p > e)
				return -1;
#if 0
			/* it should have exactly reached rrpaylen if only one
			 * CNAME, else somewhere in the middle */

			if (p != pay + rrpaylen) {
				lwsl_err("%s: cname name bad len %d\n", __func__, rrpaylen);

				return -1;
			}
#endif
			// lwsl_notice("%s: recursing looking for %s\n", __func__, stack[stp].name);

			lwsl_info("%s: recursing looking for %s\n", __func__,
					stack[stp].name);

			/* when we unstack, resume from here */
			stack[stp].p = pay + rrpaylen;
			restart = 1;
			break;

		case LWS_ADNS_RECORD_RRSIG:
		case LWS_ADNS_RECORD_DNSKEY:
		case LWS_ADNS_RECORD_DS:
		case LWS_ADNS_RECORD_NSEC:
		case LWS_ADNS_RECORD_NSEC3:
		case LWS_ADNS_RECORD_SOA:
		case LWS_ADNS_RECORD_HTTPS:
			/* We pass these DNSSEC-related records to the callback so
			 * it can store/evaluate them.
			 */
			// lwsl_notice("lws_adns_iterate: Calling CB for DNSSEC RR %d (len %d)\n", rrtype, rrpaylen);
			cb(rrname, opaque, ttl, rrtype, rrpaylen, p);
			if (rrtype == LWS_ADNS_RECORD_HTTPS)
				found++;
			break;

		default:
			if (rrtype == expqtype) {
				/* what we asked for, eg, TXT */
				cb(rrname, opaque, ttl, rrtype, rrpaylen, p);
				found++;
				break;
			}
			lwsl_info("%s: skipping RR type %d\n", __func__, rrtype);
			break;
		}

		if (restart)
			break;

skip:
		p += rrpaylen;
	}

		if (restart)
			continue;

		break;
	} while (1);

	if (inq)
		/* it ended before the question we have to see echoed */
		return -1;

	if (found)
		return 0; /* resolved from inside this response */

	if (!follow && cname_seen)
		/* the CNAME of the queried name, at stack[1] */
		stp = 1;

	if (!stp || !cname)
		return 1; /* we didn't find anything, but we didn't error */

	/*
	 * This implies there wasn't any usable definition for the
	 * CNAME in the end, eg, only AAAA when we needed an A.
	 *
	 * It's also legit if the DNS just returns the CNAME, and that server
	 * did not directly know the next step in resolution of the CNAME, so
	 * instead of putting the resolution elsewhere in the response, has
	 * told us just the CNAME and left it to us to find out its resolution
	 * separately.
	 *
	 * The target was held to less than DNS_MAX - 1 chars, not counting
	 * a final '.', when it was decoded, so it fits.
	 */

	lwsl_info("%s: '%s' -> CNAME '%s' resolution not provided\n",
			__func__, expname, stack[stp].name);

	lws_strncpy(cname, stack[stp].name, DNS_MAX);

	return 2;
}

/*
 * Ask again, about a different name: the CNAME target we were pointed at, or
 * the next candidate in the search list.  The caller writes the new name
 * into the working copy; this gives the query a new tid and forgets
 * everything about the old name, so answers still to come for it don't match
 * the tid and are dropped, and asks for the write.
 *
 * Returns 0 if the query was restarted, or nonzero if it must be failed.
 */

int
lws_adns_q_restart(lws_adns_q_t *q)
{
	if (lws_async_dns_get_new_tid(q->context, q))
		return -1;

	q->asked = q->responded = q->failed_halves = 0;
#if defined(LWS_WITH_IPV6)
	q->sent[1] = 0;
#endif
	q->sent[0] = 0;
	q->is_synthetic = 0;
	q->issue_time = lws_now_usecs();

	if (q->firstcache)
		lws_adns_cache_destroy(q->firstcache);
	q->firstcache = NULL;
	q->last = NULL; /* it pointed into the cache we just freed */

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	/*
	 * Nothing validated, or being validated, for the old name has
	 * anything to say about the new one: its answers have to validate
	 * on their own account.  A validation still pending for the other
	 * half of an address pair would otherwise complete the new query
	 * with the new name's records when it settled.
	 */
	lws_adns_dnssec_q_destroy(q);
	q->dnssec_verify_rrsig = 0;
	q->dnssec_valid_mask = 0;
	q->dnssec_need_mask = 0;
	q->dnssec_chk_cname = 0;
#endif

	/*
	 * A new question, asked from new sockets: the old ones' ports were
	 * on the wire with the old question
	 */
	if (lws_adns_q_socks_bind(q))
		return -1;

	lws_callback_on_writable(lws_adns_q_wsi(q));

	return 0;
}

/*
 * The name we asked about is a CNAME for target: restart the query about
 * the target.  The region behind q is DNS_MAX for the working copy of the
 * name and DNS_MAX for the pristine copy of the original name at +DNS_MAX,
 * which is what the cache entry is created against, so it must not be
 * walked into.
 *
 * The CNAME target was already length-checked when it was decoded, this is
 * just belt-and-braces on the actual destination.
 *
 * Returns 0 if the query was restarted, or nonzero if it must be failed.
 */

int
lws_adns_q_cname_restart(lws_adns_q_t *q, const char *target)
{
	char *cp = (char *)&q[1], *cpe = cp + DNS_MAX - 1;
	int n = 0;

	if (++q->recursion >= DNS_RECURSION_LIMIT) {
		lwsl_err("%s: recursion overflow\n", __func__);

		return -1;
	}

	while (target[n] && cp < cpe)
		*cp++ = (char)tolower((uint8_t)target[n++]);

	if (target[n]) {
		lwsl_notice("%s: CNAME target too long\n", __func__);

		return -1;
	}

	/* trim the following . if any */
	if (n && cp[-1] == '.')
		cp--;
	*cp = '\0';

	/*
	 * A CNAME target is a name in its own right, the search list has
	 * nothing more to add to it
	 */
	q->search_steps = 0;

	return lws_adns_q_restart(q);
}

/*
 * The results area behind the cache object holds two kinds of object, and the
 * addrinfo entries have to come first and contiguously: the addrinfo results
 * we hand out are found again at free time by looking back one cache object
 * from the head addrinfo (lws_async_dns_freeaddrinfo()), and a consumer that
 * walked into an lws_adns_rr_t as if it were an addrinfo would be following
 * pointers made of RDATA.
 *
 * So we account for the two regions separately, and lws_async_dns_store()
 * fills them from their own bases.
 */

int
lws_async_dns_estimate(const char *name, void *opaque, uint32_t ttl,
			adns_query_type_t type, uint16_t rrpaylen, const uint8_t *payload)
{
	lws_adns_est_t *est = (lws_adns_est_t *)opaque;

	if (est->only_type && type != est->only_type)
		return 0; /* lws_async_dns_store() won't keep it either */

	switch (type) {
	case LWS_ADNS_RECORD_AAAA:
#if defined(LWS_WITH_IPV6)
		est->ai += adns_align_len(sizeof(struct addrinfo) +
					  sizeof(struct sockaddr_in6));
#endif
		/* without v6, lws_async_dns_store() skips it */
		break;

	case LWS_ADNS_RECORD_A:
		est->ai += adns_align_len(sizeof(struct addrinfo) +
					  sizeof(struct sockaddr_in));
		break;

	default:
		/*
		 * DNSSEC-related and HTTPS records don't produce addrinfos,
		 * they are stashed as lws_adns_rr_t in the second region
		 */
		est->rr += adns_align_len(sizeof(lws_adns_rr_t) + rrpaylen);
		break;
	}

	/* must match the strides used by lws_async_dns_store() */

	return 0;
}

struct adstore {
	const char *name;
	struct addrinfo *pos;		/* where the next addrinfo goes */
	struct addrinfo *prev;
	uint8_t *rr_free;		/* where the next lws_adns_rr_t goes */
	const uint8_t *ai_end;		/* end of the addrinfo region */
	const uint8_t *rr_end;		/* end of the rr region */
	lws_adns_rr_t *rr_first;
	lws_adns_rr_t *rr_pos;
	int ctr;			/* addrinfos we stored */
	int rr_ctr;			/* other RRs we stored */
	uint32_t smallest_ttl;
	uint16_t only_type;		/* if nonzero, the only type kept */
	uint8_t flags;
};

/*
 * Callback for each A or AAAA record, creating getaddrinfo-compatible results
 * into the preallocated exact-sized storage.
 */
int
lws_async_dns_store(const char *name, void *opaque, uint32_t ttl,
		    adns_query_type_t type, uint16_t rrpaylen,
		    const uint8_t *payload)
{
	struct adstore *adst = (struct adstore *)opaque;
#if defined(_DEBUG)
	char buf[48];
#endif
	size_t i;

	/*
	 * A query that validates only keeps the records of the type it asked
	 * for, which are the ones the RRSIG it validates with covers: anything
	 * else in the response isn't signed by it, and must not be published,
	 * or served from the cache, as validated.
	 */
	if (adst->only_type && type != adst->only_type)
		return 0;

	/*
	 * DNSSEC records do not produce IPv4/IPv6 address entries.
	 * We stash them into lws_adns_rr_t linked list.
	 */
	if (type != LWS_ADNS_RECORD_A && type != LWS_ADNS_RECORD_AAAA) {
		lws_adns_rr_t *rr = (lws_adns_rr_t *)adst->rr_free;
		size_t stride = adns_align_len(sizeof(lws_adns_rr_t) + rrpaylen);

		/*
		 * The estimate pass walked the same packet with the same rules,
		 * so this cannot happen... but we are placing objects in an
		 * allocation sized elsewhere, using lengths from the wire
		 */

		if (adst->rr_free + stride > adst->rr_end) {
			lwsl_err("%s: rr overflow\n", __func__);

			return -1;
		}

		rr->next = NULL;
		rr->type = type;
		rr->paylen = rrpaylen;
		memcpy(&rr[1], payload, rrpaylen);

		if (!adst->rr_first)
			adst->rr_first = rr;
		else
			adst->rr_pos->next = rr;
		adst->rr_pos = rr;

		adst->rr_free += stride;
		adst->rr_ctr++;

		return 0;
	}

#if defined(LWS_WITH_IPV6)
	i = type == LWS_ADNS_RECORD_AAAA ? sizeof(struct sockaddr_in6) :
					   sizeof(struct sockaddr_in);
#else
	/*
	 * A v4-only build, eg, on an lwIP without v6, can't use an AAAA, and
	 * may not even have a sockaddr_in6 to put it in
	 */
	if (type == LWS_ADNS_RECORD_AAAA)
		return 0;

	i = sizeof(struct sockaddr_in);
#endif

	if ((const uint8_t *)adst->pos + adns_align_len(
				sizeof(struct addrinfo) + i) > adst->ai_end) {
		lwsl_err("%s: addrinfo overflow\n", __func__);

		return -1;
	}

	if (ttl < adst->smallest_ttl || !adst->ctr)
		adst->smallest_ttl = ttl;

	if (adst->prev)
		adst->prev->ai_next = adst->pos;
	adst->prev = adst->pos;

	adst->pos->ai_flags = 0;
	adst->pos->ai_family = type == LWS_ADNS_RECORD_AAAA ?
						AF_INET6 : AF_INET;
	adst->pos->ai_socktype = SOCK_STREAM;
	adst->pos->ai_protocol = IPPROTO_UDP; /* no meaning */
	adst->pos->ai_addrlen = (socklen_t)i;
	adst->pos->ai_canonname = (char *)adst->name;
	adst->pos->ai_addr = (struct sockaddr *)&adst->pos[1];
	adst->pos->ai_next = NULL;

#if defined(LWS_WITH_IPV6)
	if (type == LWS_ADNS_RECORD_AAAA) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&adst->pos[1];

		i = sizeof(*in6);
		memset(in6, 0, i);
		in6->sin6_family = (sa_family_t)adst->pos->ai_family;
		memcpy(in6->sin6_addr.s6_addr, payload, 16);
		adst->flags |= 2;
	} else
#endif
	{
		struct sockaddr_in *in = (struct sockaddr_in *)&adst->pos[1];

		i = sizeof(*in);
		memset(in, 0, i);
		in->sin_family = (sa_family_t)adst->pos->ai_family;
		memcpy(&in->sin_addr.s_addr, payload, 4);
		adst->flags |= 1;
	}

	adst->pos = (struct addrinfo *)((uint8_t *)adst->pos +
				adns_align_len(sizeof(struct addrinfo) + i));

#if defined(_DEBUG)
	if (lws_write_numeric_address(payload,
				type == LWS_ADNS_RECORD_AAAA ? 16 : 4,
							buf, sizeof(buf)) > 0)
		lwsl_info("%s: %d: %s: %s\n", __func__, adst->ctr,
				adst->name, buf);
#endif
	adst->ctr++;

	return 0;
}

/*
 * We want to parse out all A or AAAA records
 */

static void
lws_adns_parse_udp_inner(lws_async_dns_t *dns, const uint8_t *pkt, size_t len,
			 lws_async_dns_server_t *dsrv, const struct lws *via);

/*
 * Every question q asked has its answer, or has been given up on: hand what
 * we have to everybody waiting on it, or fail it.  Also where a validation
 * that held the results finishes.
 */

void
lws_adns_q_conclude(lws_adns_q_t *q)
{
	lws_adns_cache_t *c = q->firstcache;

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	if (q->dnssec_verify_rrsig)
		/* the results are held until every validation has finished */
		return;

	if (lws_adns_q_validates(q)) {
		if (!q->dnssec_need_mask || q->dnssec_stale ||
		    (q->dnssec_valid_mask & q->dnssec_need_mask) !=
						q->dnssec_need_mask) {
			lwsl_notice("%s: not all responses validated\n",
				    __func__);
			goto fail;
		}
		q->dnssec_valid = 1;
	}
#endif

	if (q->failed_halves) {
		lws_usec_t until = LWS_ADNS_PARTIAL_TTL_S * LWS_US_PER_SEC;

		/*
		 * The half that answered has to have given us something, an
		 * address or that the name doesn't exist: an empty answer to
		 * it alone doesn't mean the name has no addresses
		 */
		if (!c || (!c->results && !c->nxdomain))
			goto fail;

		/* half an answer, so we want to ask again soon */
		if (c->sul.us - lws_now_usecs() > until)
			lws_sul_schedule(q->context, 0, &c->sul, sul_cb_expire,
					 until);
	}

	lwsl_info("%s: completing %s\n", __func__, c ? c->name : "NULL");

	if (c) {
		/* it may be found in the cache now */
		c->incomplete = 0;
		if (c->chain)
			c->chain->incomplete = 0;
	}
	q->go_nogo = METRES_GO;
	lws_adns_q_finish(q, c);

	return;

fail:
	q->go_nogo = METRES_NOGO;
	if (c) {
		lws_adns_cache_destroy(c);
		q->firstcache = NULL;
	}
	lws_adns_q_finish(q, NULL);
}

void
lws_adns_parse_via(lws_async_dns_t *dns, const uint8_t *pkt, size_t len,
		   lws_async_dns_server_t *dsrv, const struct lws *via)
{
	/*
	 * A validation started from inside the parse issues sub-queries,
	 * and a new query may reload the nameserver list when they all
	 * look failed, destroying every query on the old servers... the one
	 * being parsed included.  The reload is deferred while a parse is on
	 * the stack.
	 */
	dns->in_parse++;
	lws_adns_parse_udp_inner(dns, pkt, len, dsrv, via);
	dns->in_parse--;
}

/* a response from somewhere other than one of our sockets, eg, a test's */

void
lws_adns_parse_udp(lws_async_dns_t *dns, const uint8_t *pkt, size_t len,
		   lws_async_dns_server_t *dsrv)
{
	lws_context_lock(dns->cx, __func__); /* -------------------- cx { */
	lws_adns_parse_via(dns, pkt, len, dsrv, NULL);
	lws_context_unlock(dns->cx); /* } cx */
}

static void
lws_adns_parse_udp_inner(lws_async_dns_t *dns, const uint8_t *pkt, size_t len,
			 lws_async_dns_server_t *dsrv, const struct lws *via)
{
	const char *nm, *nmcname;
	lws_adns_cache_t *c;
	struct adstore adst;
	lws_adns_est_t est;
	lws_adns_q_t *q;
	size_t alloc;
	int n, rn, rcode, nxdomain = 0;

	// lwsl_hexdump_notice(pkt, len);

	/* we have to at least have the header */

	if (len < DHO_SIZEOF || len > LWS_ADNS_MAX_PAYLOAD)
		return;

	/* we asked with one query, so anything else is bogus */

	if (lws_ser_ru16be(pkt + DHO_NQUERIES) != 1)
		return;

	/* match both A and AAAA queries if any */

	q = lws_adns_get_query(dns, 0, lws_ser_ru16be(pkt + DHO_TID), NULL,
			       0);
	if (!q) {
		lwsl_info("%s: dropping unknown query tid 0x%x\n",
			    __func__, lws_ser_ru16be(pkt + DHO_TID));

		return;
	}

	/*
	 * The port it arrived on is the other half of the secret: it must
	 * be one the query asked from, not another query's (RFC 5452 9.2)
	 */

	if (via && !lws_adns_q_uses_wsi(q, via)) {
		lwsl_info("%s: tid 0x%x: answer on another query's socket\n",
			  __func__, lws_ser_ru16be(pkt + DHO_TID));

		return;
	}

#if 0
	{
		int rcode = lws_ser_ru16be(pkt + DHO_FLAGS) & 0x0F;
		lwsl_notice("%s: Received DNS response for %s, RCODE=%d, ANSWERS=%d\n",
			__func__, ((const char *)&q[1]) + DNS_MAX, rcode, lws_ser_ru16be(pkt + DHO_NANSWERS));
	}
#endif

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	if (q->dnssec_chk_cname)
		/*
		 * The queried name is a CNAME, and we are only waiting for
		 * the CNAME to validate before we ask about its target: what
		 * else is answered about the old name no longer matters
		 */
		return;
#endif

	/* which of our questions, if it is an address lookup's pair */

	rn = lws_adns_q_is_addr(q) &&
	     lws_ser_ru16be(pkt + DHO_TID) == q->tid[1] ? 2 : 1;

	/*
	 * Whatever it says, the answer has to be to the question we asked with
	 * that tid: matching the tid alone leaves a spoofer 16 bits to guess,
	 * and the question is checked here, before anything, including the
	 * rcode, TC or an empty answer section, is believed (RFC 5452 9.1)
	 */

	if (lws_adns_question_mismatch(pkt, len, (const char *)&q[1],
				       lws_adns_q_resp_type(q, rn))) {
		lwsl_info("%s: tid 0x%x: answer to a different question\n",
			  __func__, lws_ser_ru16be(pkt + DHO_TID));

		return;
	}

	if (q->responded & rn) {
		lwsl_notice("%s: dup\n", __func__);
		return;
	}

	if (dsrv && q->broadsiding && q->issue_time)
		/* Record response time for the server that won the race! */
		lws_adns_dsrv_rtt(dsrv, lws_now_usecs() - q->issue_time);
	else if (q->dsrv && q->issue_time)
		/* Record response time for the pre-selected server */
		lws_adns_dsrv_rtt(q->dsrv, lws_now_usecs() - q->issue_time);

	q->responded = (uint8_t)(q->responded | rn);

	/* did we get truncated? */
	if ((lws_ser_ru16be(pkt + DHO_FLAGS) & 0x0200) && !q->is_tcp) {
		lwsl_notice("%s: ADNS truncated, falling back to TCP for %s\n",
			    __func__, ((const char *)&q[1]) + DNS_MAX);

		q->responded = (uint8_t)(q->responded & ~rn);
		q->asked = 0;
		q->sent[0] = 0;
#if defined(LWS_WITH_IPV6)
		q->sent[1] = 0;
#endif
		if (lws_async_dns_create_tcp_wsi(q)) {
			q->go_nogo = METRES_NOGO;
			goto fail_out;
		}

		return;
	}

	/*
	 * Only NOERROR and NXDOMAIN are statements about the name that we can
	 * cache.  SERVFAIL, REFUSED, FORMERR, NOTIMP etc are the server
	 * declining to answer at all... caching those as an empty result for
	 * the default ttl turned a transient resolver problem into an hour
	 * of "no such name", and hid from the requester that it was the
	 * resolver, not the name, that failed.  Fail the query instead, so
	 * the requester gets LADNS_RET_FAILED and applies its retry budget.
	 */

	/*
	 * A name that doesn't exist under one search domain may under the
	 * next, or as given: NXDOMAIN moves the query on to the next
	 * candidate, and so does SERVFAIL, as libc does, since a resolver
	 * may refuse to look up a name it can't route rather than deny it.
	 * The last candidate's answer is the one that stands.
	 */

	rcode = lws_ser_ru16be(pkt + DHO_FLAGS) & 0x0f;

	/*
	 * Of an A / AAAA pair, the server declining one half says nothing
	 * about the other: resolvers that SERVFAIL AAAA but answer A are
	 * common (some home routers, DNS64).  Give up on just that half, not
	 * caching anything for it, and let the other half's answer stand.  It
	 * is only when both halves failed that the query is failed (or moves
	 * on to the next search candidate) as below.
	 */

	if (rcode && rcode != 3 && q->asked == 3 &&
	    !(q->failed_halves & (q->asked & ~rn))) {
		lwsl_info("%s: %s: rcode %d for half %d\n", __func__,
			  ((const char *)&q[1]) + DNS_MAX, rcode, rn);
		q->failed_halves = (uint8_t)(q->failed_halves | rn);
		if (q->responded == q->asked)
			lws_adns_q_conclude(q);

		/* else the other half is still to come */
		return;
	}

	switch (rcode) {
	case 0: /* NOERROR */
		break;
	case 3: /* NXDOMAIN */
		n = lws_adns_q_search_next(q);
		if (!n)
			return; /* asking under the next search domain */
		if (n < 0)
			goto fail_out;
		nxdomain = 1;
		break;
	case 2: /* SERVFAIL */
		n = lws_adns_q_search_next(q);
		if (!n)
			return;
		/* fallthru */
	default:
		lwsl_info("%s: %s: rcode %d, failing query\n", __func__,
			    ((const char *)&q[1]) + DNS_MAX, rcode);
		q->go_nogo = METRES_NOGO;
		goto fail_out;
	}

	/* we want to confirm the results against what we last requested... */

	nmcname = ((const char *)&q[1]);

	/*
	 * First walk the packet figuring out the allocation needed for all
	 * the results.  Produce the following layout at c
	 *
	 *  lws_adns_cache_t: new cache object
	 *  [struct addrinfo + struct sockaddr_in or _in6]: for each A or AAAA
	 *  [lws_adns_rr_t + rdata]: for each other RR we keep
	 *  char []: copy of resolved name
	 *
	 * The addrinfos must come first, and all together: c->results is
	 * handed to consumers that walk it as a struct addrinfo list, and
	 * lws_async_dns_freeaddrinfo() finds the cache object again by looking
	 * back one from the head addrinfo.
	 */

	/* but we want to create the cache entry against the original request */

	nm = ((const char *)&q[1]) + DNS_MAX;
	n = (int)strlen(nm) + 1;

	est.ai = 0;
	est.rr = 0;
	est.only_type = 0;
#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	if (lws_adns_q_validates(q))
		est.only_type = lws_adns_q_resp_type(q, rn);
#endif
	if (lws_ser_ru16be(pkt + DHO_NANSWERS) || lws_ser_ru16be(pkt + DHO_NAUTH)) {
		char cname[DNS_MAX];
		int ir = lws_adns_iterate(q, pkt, (int)len, nmcname,
					  lws_async_dns_estimate, &est, cname);
		if (ir < 0)
			goto fail_out;

		if (ir == 2) { /* CNAME recursive resolution */
#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
			if (lws_adns_q_validates(q)) {
				/*
				 * The CNAME itself has to validate before we
				 * believe it and go and ask about its target
				 */
				if (lws_adns_dnssec_cname(q, pkt, len,
							  (uint8_t)rn, cname) < 0)
					goto fail_out;

				/* restarted, or waiting on the CNAME's zone */
				return;
			}
#endif
			if (lws_adns_q_cname_restart(q, cname))
				goto fail_out;

			return;
		}
	}

	alloc = sizeof(lws_adns_cache_t) + est.ai + est.rr + (unsigned int)n;

	lwsl_info("%s: create cache entry for %s, %zu\n", __func__, nm,
			alloc - sizeof(lws_adns_cache_t));
	c = lws_malloc(alloc + 1, "async-dns-entry");
	if (!c) {
		lwsl_err("%s: OOM %zu\n", __func__, alloc);
		goto fail_out;
	}
	memset(c, 0, sizeof(*c));
	c->cx = dns->cx;
	c->nxdomain = (uint8_t)nxdomain;

	/* place it at end, no need to care about alignment padding */
	c->name = adst.name = ((const char *)c) + alloc - n;
	memcpy((char *)c->name, nm, (unsigned int)n);

	/*
	 * Then walk the packet again, placing the objects we accounted for
	 * the first time into the result allocation after the cache object
	 * and copy of the name
	 */

	adst.pos = (struct addrinfo *)&c[1];
	adst.ai_end = (const uint8_t *)&c[1] + est.ai;
	adst.rr_free = (uint8_t *)&c[1] + est.ai;
	adst.rr_end = adst.rr_free + est.rr;
	adst.prev = NULL;
	adst.rr_first = NULL;
	adst.rr_pos = NULL;
	adst.ctr = 0;
	adst.rr_ctr = 0;
	adst.smallest_ttl = 3600;
	adst.only_type = est.only_type;
	adst.flags = 0;

	/*
	 * smallest_ttl applies as it is to empty results (NXDOMAIN), or is
	 * set to the minimum ttl seen in all the results, up to
	 * LWS_ADNS_CACHE_MAX_TTL.
	 */

	if ((lws_ser_ru16be(pkt + DHO_NANSWERS) || lws_ser_ru16be(pkt + DHO_NAUTH)) &&
	    lws_adns_iterate(q, pkt, (int)len, nmcname, lws_async_dns_store,
			     &adst, NULL) < 0) {
		lws_free(c);
		goto fail_out;
	}

	if (lws_ser_ru16be(pkt + DHO_NANSWERS) || lws_ser_ru16be(pkt + DHO_NAUTH)) {
		/*
		 * The addrinfo region starts at &c[1] and only ever contains
		 * addrinfos, so if we stored any, the first one is there
		 */
		c->results = adst.ctr ? (struct addrinfo *)&c[1] : NULL;
		c->rr_results = adst.rr_first;

		if (q->last && c->results) /* chain the second one on */
			*q->last = c->results;
		else if (c->results) /* first one had no results, set first guy's c->results */
			if (q->firstcache)
				q->firstcache->results = c->results;
	}

	if (adst.prev) /* so we know where to continue the addrinfo list */
		/* can be NULL if first resp empty */
		q->last = &adst.prev->ai_next;

	if (q->firstcache) { /* also need to free chain when we free this guy */
		q->firstcache->chain = c;
		c->firstcache = q->firstcache;
	} else {

		q->firstcache = c;
		c->refcount++;
		/*
		 * Until this query has completed, and for a query that
		 * validates, until validation has passed, nobody else may
		 * find this entry: it was visible as soon as it was listed,
		 * so another requester for the name was served the
		 * unvalidated addresses from the cache while the DNSKEY
		 * lookup was still out (a bypass of REQUIRE).  Cleared
		 * where the query completes.
		 */
		c->incomplete = 1;

		/*
		 * Only register the first one into the cache...
		 * Trim the oldest cache entry if necessary
		 */

		lws_async_dns_trim_cache(dns);

		/*
		 * cache the first results object... if a second one comes,
		 * we won't directly register it but will chain it on to this
		 * first one and continue to addinfo ai_next linked list from
		 * the first into the second
		 */

		c->flags = adst.flags;
		lws_dll2_add_head(&c->list, &dns->cached);
		if (adst.smallest_ttl > LWS_ADNS_CACHE_MAX_TTL)
			adst.smallest_ttl = LWS_ADNS_CACHE_MAX_TTL;
		lwsl_info("%s: added %s to cache, rr_results = %p, ttl = %u\n", __func__, c->name, c->rr_results, (unsigned int)adst.smallest_ttl);
		/* lws_sul_schedule() takes a delay, it adds now itself */
		lws_sul_schedule(q->context, 0, &c->sul, sul_cb_expire,
				 (lws_usec_t)adst.smallest_ttl * LWS_US_PER_SEC);
	}

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	if (lws_adns_q_validates(q)) {
		/*
		 * Each response of an A / AAAA pair carries its own RRSIG over
		 * its own RRset and contributes its own records to the result,
		 * so each of them that brought anything must validate on its
		 * own account... validating just the first of the pair let the
		 * other half in unsigned.
		 */
		/*
		 * Anything this response contributed to the result has to be
		 * covered: records of the asked type are taken from the
		 * authority section as well as the answers, so gating on the
		 * answer count alone let an authority-only response store
		 * unsigned records and report them validated
		 */
		if (adst.ctr || adst.rr_first) {
			q->dnssec_need_mask = (uint8_t)(q->dnssec_need_mask | rn);

			if (!(q->dnssec_valid_mask & rn) &&
			    !(q->dnssec_verify_rrsig & rn)) {
				n = lws_adns_dnssec_verify(q, pkt, len,
							   (uint8_t)rn,
							   adst.ctr + adst.rr_ctr);
				if (n < 0) {
					q->go_nogo = METRES_NOGO;
					goto fail_out;
				}
				if (n == 0)
					q->dnssec_valid_mask = (uint8_t)
						(q->dnssec_valid_mask | rn);
			}
		}
	}
	/* else: not validating, so not claiming LWS_ADNS_DNSSEC_VALID either */
#endif

	if ((q->qtype == LWS_ADNS_RECORD_A || q->qtype == LWS_ADNS_RECORD_AAAA) &&
	    q->responded != q->asked)
		return;

	lws_adns_q_conclude(q);

	return;

fail_out:
	if (q->firstcache) {
		lws_adns_cache_destroy(q->firstcache);
		q->firstcache = NULL;
	}
	lws_adns_q_finish(q, NULL);
}

