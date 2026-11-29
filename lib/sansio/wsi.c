/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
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

const char *lws_wsi_tag(struct lws *wsi) {
	if (!wsi)
		return "[null wsi]";
	return lws_lc_tag(&wsi->lc);
}


#if defined(LWS_WITH_STATE_TRACE) || defined(LWS_WITH_STATE_CHECK)
#define lws_state_hook(wsi, fo, f, to, t, how, ev) \
		lws_wsi_state_changed(wsi, fo, f, to, t, how, ev)
#else
/* consume the old-state argument so the setters need no #if of their own */
#define lws_state_hook(wsi, fo, f, to, t, how, ev) \
				do { (void)(fo); (void)(f); (void)(ev); } while (0)
#endif

const enum lwsi_state lws_lrs_of_close[16] = {
	[LCS_NONE]			= LRS_UNCONNECTED, /* not used */
	[LCS_WAITING_TO_SEND_CLOSE]	= LRS_WAITING_TO_SEND_CLOSE,
	[LCS_RETURNED_CLOSE]		= LRS_RETURNED_CLOSE,
	[LCS_AWAITING_CLOSE_ACK]	= LRS_AWAITING_CLOSE_ACK,
	[LCS_CLOSING]			= LRS_UNCONNECTED, /* not used */
	[LCS_FLUSHING_BEFORE_CLOSE]	= LRS_FLUSHING_BEFORE_CLOSE,
	[LCS_CLOSE_WHEN_FLUSHED]	= LRS_FLUSHING_BEFORE_CLOSE,
	[LCS_SHUTDOWN]			= LRS_SHUTDOWN,
	[LCS_DEAD_SOCKET]		= LRS_DEAD_SOCKET,
	[LCS_USER_TOLD]			= LRS_DEAD_SOCKET,
};

const enum lwsi_state lws_lrs_of_transport[16] = {
	[LTS_NONE]				= LRS_UNCONNECTED, /* not used */
	[LTS_WAITING_DNS]			= LRS_WAITING_DNS,
	[LTS_WAITING_CONNECT]			= LRS_WAITING_CONNECT,
	[LTS_WAITING_PROXY_REPLY]		= LRS_WAITING_PROXY_REPLY,
	[LTS_WAITING_SSL]			= LRS_WAITING_SSL,
	[LTS_WAITING_SOCKS_GREETING_REPLY]	= LRS_WAITING_SOCKS_GREETING_REPLY,
	[LTS_WAITING_SOCKS_CONNECT_REPLY]	= LRS_WAITING_SOCKS_CONNECT_REPLY,
	[LTS_WAITING_SOCKS_AUTH_REPLY]		= LRS_WAITING_SOCKS_AUTH_REPLY,
	[LTS_SSL_INIT]				= LRS_SSL_INIT,
	[LTS_SSL_ACK_PENDING]			= LRS_SSL_ACK_PENDING,
	[LTS_AWAITING_SSL_ACCEPT]		= LRS_AWAITING_SSL_ACCEPT,
	[LTS_FAILED]				= LRS_UNCONNECTED,
	[LTS_RESTARTING]			= LRS_UNCONNECTED,
};

/* the transport phase an LRS_ constant stands for, or LTS_NONE */

static enum lws_transport_phase
lws_lts_of_lrs(lws_wsi_state_t lrs)
{
	unsigned int n;

	for (n = LTS_WAITING_DNS; n <= LTS_AWAITING_SSL_ACCEPT; n++)
		if ((lws_wsi_state_t)lws_lrs_of_transport[n] == (lrs & LRS_MASK))
			return (enum lws_transport_phase)n;

	return LTS_NONE;
}

const enum lwsi_state lws_lrs_of_carrier[16] = {
	[LCR_NONE]			= LRS_UNCONNECTED, /* not used */
	[LCR_H1C_ISSUE_HANDSHAKE]	= LRS_H1C_ISSUE_HANDSHAKE,
	[LCR_H1C_ISSUE_HANDSHAKE2]	= LRS_H1C_ISSUE_HANDSHAKE2,
	[LCR_WAITING_SERVER_REPLY]	= LRS_WAITING_SERVER_REPLY,
	[LCR_H2_AWAIT_PREFACE]		= LRS_H2_AWAIT_PREFACE,
	[LCR_H2_AWAIT_SETTINGS]		= LRS_H2_AWAIT_SETTINGS,
	[LCR_H2_WAITING_TO_SEND_HEADERS] = LRS_H2_WAITING_TO_SEND_HEADERS,
	[LCR_H1_UPGRADE]		= LRS_H1_UPGRADE,
	[LCR_MQTTC_IDLE]		= LRS_MQTTC_IDLE,
	[LCR_MQTTC_AWAIT_CONNACK]	= LRS_MQTTC_AWAIT_CONNACK,
	[LCR_ESTABLISHED]		= LRS_ESTABLISHED, /* not used */
};

/* the carrier phase an LRS_ constant stands for, or LCR_NONE */

static enum lws_carrier_phase
lws_lcr_of_lrs(lws_wsi_state_t lrs)
{
	unsigned int n;

	for (n = LCR_H1C_ISSUE_HANDSHAKE; n < LCR_ESTABLISHED; n++)
		if ((lws_wsi_state_t)lws_lrs_of_carrier[n] == (lrs & LRS_MASK))
			return (enum lws_carrier_phase)n;

	return LCR_NONE;
}

#define lws_carrier_bits(lcr) ((lws_wsi_state_t)(lcr) << LWSI_CARRIER_SHIFT)

void
lws_wsi_set_transport_ev(struct lws *wsi, enum lws_transport_phase phase,
			 const char *ev)
{
	lws_wsi_state_t old = wsi->wsistate;

	wsi->wsistate = (old & ~LWSI_TRANSPORT_MASK) |
			((lws_wsi_state_t)phase << LWSI_TRANSPORT_SHIFT);
	lws_state_hook(wsi, wsi->role_ops, old, wsi->role_ops, wsi->wsistate,
		       "set_transport", ev);

	lwsl_wsi_debug(wsi, "lwsi_set_transport 0x%lx -> 0x%lx",
			(unsigned long)old, (unsigned long)wsi->wsistate);
}

void
lwsi_set_skt_unusable(struct lws *wsi, int on)
{
	lws_wsi_state_t old = wsi->wsistate;

	if (on)
		wsi->wsistate |= LWSIFS_SKT_UNUSABLE;
	else
		wsi->wsistate &= ~LWSIFS_SKT_UNUSABLE;
	lws_state_hook(wsi, wsi->role_ops, old, wsi->role_ops, wsi->wsistate,
		       "set_unusable", NULL);
}

void
lws_wsi_set_close_ev(struct lws *wsi, enum lws_close_phase phase,
		     const char *ev)
{
	lws_wsi_state_t old = wsi->wsistate;

	wsi->wsistate = (old & ~LWSI_CLOSE_MASK) |
			((lws_wsi_state_t)phase << LWSI_CLOSE_SHIFT);
	lws_state_hook(wsi, wsi->role_ops, old, wsi->role_ops, wsi->wsistate,
		       "set_close", ev);

	lwsl_wsi_debug(wsi, "lwsi_set_close 0x%lx -> 0x%lx", (unsigned long)old,
			(unsigned long)wsi->wsistate);
}

void lws_wsi_set_state_ev(struct lws *wsi, lws_wsi_state_t lrs, const char *ev) {
	lws_wsi_state_t old = wsi->wsistate, w;
	enum lws_carrier_phase lcr = lws_lcr_of_lrs(lrs);

	/* the close and transport machines have their own setters and bits */
	assert((lrs & 0xff) < (LRS_WAITING_TO_SEND_CLOSE & 0xff) ||
	       (lrs & 0xff) > (LRS_DEAD_SOCKET & 0xff));
	assert(lws_lts_of_lrs(lrs) == LTS_NONE);
	/* a wsi being retargeted has no live state until its restart */
	assert(lwsi_transport(wsi) != LTS_RESTARTING);

	/* setting any live state completes any transport phase */
	w = old & ~LWSI_TRANSPORT_MASK;

	if (lcr != LCR_NONE && (w & LWSI_CARRIER_MASK) !=
					lws_carrier_bits(LCR_ESTABLISHED))
		/* a handshake state while the handshake is still going on */
		w = (w & ~LWSI_CARRIER_MASK) | lws_carrier_bits(lcr);
	else {
		/*
		 * A transaction state, which means the carrier is
		 * established from now on, or a handshake-named state on an
		 * established carrier, which is a per-transaction phase: both
		 * go in the live bits
		 */
		if ((lrs & LRS_MASK) == LRS_UNCONNECTED)
			w &= ~LWSI_CARRIER_MASK;
		else
			w = (w & ~LWSI_CARRIER_MASK) |
			    lws_carrier_bits(LCR_ESTABLISHED);
		w = (w & ~(lws_wsi_state_t)LRS_MASK) | lrs;
	}

	wsi->wsistate = w;
	lws_state_hook(wsi, wsi->role_ops, old, wsi->role_ops, wsi->wsistate,
			"set_state", ev);

	lwsl_wsi_debug(wsi, "lwsi_set_state 0x%lx -> 0x%lx", (unsigned long)old,
			(unsigned long)wsi->wsistate);
}

void lws_log_prepend_wsi(struct lws_log_cx *cx, void *obj, char **p, char *e) {
	struct lws *wsi = (struct lws *)obj;

	*p += lws_snprintf(*p, lws_ptr_diff_size_t(e, (*p)), "%s: ", lws_wsi_tag(wsi));
}

/*
 * The TLS handshake happened against whichever vhost's client-cert policy
 * SNI (or the listener default) selected.  Afterwards the peer gets to name
 * the vhost that actually serves him, in Host: / :authority, and nothing
 * re-checks TLS at that point.  So a peer can handshake under a vhost with no
 * client-cert requirement, presenting no certificate at all, and then ask to
 * be served by an mTLS-protected vhost on the same listener.
 *
 * Refuse to move him onto a vhost that requires a valid client cert unless
 * this connection actually presented one that verified.
 *
 * A verified client cert is not on its own enough either: it was verified
 * against the CA store of the vhost the handshake completed under, so it only
 * counts for a vhost whose client CA store is the same one.  Otherwise, on a
 * shared listener, a cert issued by any one mTLS vhost's CA would open every
 * other mTLS vhost there (C-318).
 *
 * lws_vhost_bind_wsi() applies this to every rebind path, refusing the move
 * and leaving the wsi on the vhost it has; the h1 (421) and h3 (REQUEST_
 * REJECTED) servers check first so the refusal is not silent, and
 * lws_tls_server_accept_completed() drops a connection that a refusal left
 * sitting on an mTLS vhost it did not satisfy.
 *
 * A bind from a TLS SNI callback is exempt: that is the handshake being set
 * up on the vhost whose client-cert policy the rest of it will run under, so
 * TLS itself enforces the requirement (see lws_vhost_bind_wsi_sni()).
 */

#if defined(LWS_WITH_TLS)
static const uint8_t *
lws_wsi_hs_ca_id(struct lws *wsi)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);
	const uint8_t *id = lws_tls_wsi_hs_ca_id(nwsi);

	if (id)
		return id;
	/*
	 * Nothing was recorded at handshake time.  Every server handshake
	 * records it when it completes, tcp's accept and quic's alike
	 * (lws_tls_server_accept_completed(), lws_tls_quic_confirm_peer()),
	 * so this is a connection that has not completed one yet: the vhost
	 * he is on now is the only one his handshake can be under.
	 */

	return wsi->a.vhost ? wsi->a.vhost->tls.client_ca_id : NULL;
}
#endif

/*
 * Nonzero if this connection's TLS handshake did not satisfy vh's
 * client-certificate requirement, whether or not he is already bound to vh.
 */

int
lws_vhost_mtls_unsatisfied(struct lws *wsi, struct lws_vhost *vh)
{
#if defined(LWS_WITH_TLS)
	union lws_tls_cert_info_results ir;
	const uint8_t *id;

	/*
	 * This is about a peer we accepted naming the vhost that serves him.
	 * Our own client connections get rebound too (the jit-trust redirect
	 * in close.c), and they have no client cert of ours to show a vhost
	 * that only inherited the option from the context info... their
	 * server-side policy is nothing to do with this.
	 */

	if (lwsi_role_client(wsi))
		return 0;

	if (!lws_check_opt(vh->options,
			   LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT))
		return 0;

	/*
	 * These two say "I only want the cert if he has one" and "leave the
	 * decision about the cert to me", ie, the vhost is not itself
	 * enforcing that a valid client cert exists.
	 */

	if (lws_check_opt(vh->options,
			  LWS_SERVER_OPTION_PEER_CERT_NOT_REQUIRED) ||
	    lws_check_opt(vh->options,
		  LWS_SERVER_OPTION_MBEDTLS_VERIFY_CLIENT_CERT_POST_HANDSHAKE))
		return 0;

	if (!lws_tls_session_ptr(lws_get_network_wsi(wsi)) ||
	    lws_io_tls_peer_cert_info(wsi, LWS_TLS_CERT_INFO_VERIFIED, &ir,
				      sizeof(ir.ns.name)) || !ir.verified) {
		lwsl_wsi_notice(wsi, "mTLS vhost %s: connection has no "
				     "verified client cert", vh->name);

		return 1;
	}

	/*
	 * He has a verified client cert... but whose CA vouched for it?
	 */

	id = lws_wsi_hs_ca_id(wsi);

	if (!id || memcmp(id, vh->tls.client_ca_id,
			  sizeof(vh->tls.client_ca_id))) {
		lwsl_wsi_notice(wsi, "mTLS vhost %s: client cert was verified "
				     "against a different CA store", vh->name);

		return 1;
	}

	return 0;
#else
	(void)wsi;
	(void)vh;

	return 0;
#endif
}

int
lws_vhost_rebind_mtls_refused(struct lws *wsi, struct lws_vhost *vh)
{
	if (vh == wsi->a.vhost)
		return 0;

	return lws_vhost_mtls_unsatisfied(wsi, vh);
}

static void
lws_validity_cb(lws_sorted_usec_list_t *sul);

/*
 * Which protocol of vh a wsi on another vhost takes when he is moved onto vh.
 *
 * His protocol is normally an entry in the protocols array of the vhost he is
 * leaving, which is freed with that vhost, and nothing makes that vhost
 * outlive him once he is not bound to it: he must not take a pointer into it
 * onto vh.  Eg, an h2 connection moved by SNI called its old vhost's protocol
 * callback from freed memory when it closed after the listening vhost had
 * gone, and an h1 one when a websocket upgrade request then came.
 *
 * If he is not bound to it yet (no BIND_PROTOCOL whose DROP_PROTOCOL must go
 * to the same callback) and has nothing allocated against it, he takes vh's
 * protocol of the same name, else vh's default one: exactly what he would
 * have had had he arrived on vh.
 *
 * If he is bound to it, or has its per-session data, he can only take vh's
 * protocol of the same name if that is the same protocol, the same callback
 * with the same size of per-session data, as it is for vhosts made from the
 * same protocols list or plugins.  Anything else can't be carried over, and
 * the move must be refused.
 *
 * A protocol that is not one of his old vhost's (eg, lws' own ws proxy one)
 * does not go away with it, and is left alone if there is no same-named one.
 *
 * Returns 0 with *np set to the protocol he should take (NULL: keep his own),
 * or nonzero if he can't be moved onto vh.
 */

static int
lws_vhost_rebind_protocol(struct lws_vhost *vh, struct lws *wsi,
			  const struct lws_protocols **np)
{
	const struct lws_protocols *op = wsi->a.protocol;
	struct lws_vhost *ov = wsi->a.vhost;
	int own, attached;

	*np = NULL;
	if (!ov || !op)
		return 0;

	own = ov->protocols && op >= ov->protocols &&
	      op < ov->protocols + ov->count_protocols;
	attached = wsi->protocol_bind_balance || !!wsi->user_space;

	if (op->name)
		*np = lws_vhost_name_to_protocol(vh, op->name);

	if (!own) {
		if (attached)
			*np = NULL;

		return 0;
	}

	if (attached) {
		if (*np && (*np)->callback == op->callback &&
		    (*np)->per_session_data_size == op->per_session_data_size)
			return 0;

		lwsl_wsi_notice(wsi, "refusing rebind to vh %s: it has no "
				     "protocol %s like the one he is bound to",
				vh->name, op->name ? op->name : "(unnamed)");

		return 1;
	}

	if (!*np && vh->count_protocols)
		*np = &vh->protocols[vh->default_protocol_index <
				     vh->count_protocols ?
					vh->default_protocol_index : 0];

	if (!*np) {
		lwsl_wsi_notice(wsi, "refusing rebind to vh %s: no protocols",
				vh->name);

		return 1;
	}

	return 0;
}

static int
_lws_vhost_bind_wsi(struct lws_vhost *vh, struct lws *wsi, int tls_hs)
{
	const struct lws_protocols *p = NULL, *np = NULL;
	const lws_retry_bo_t *old_rbo = NULL;
	char policy_moved = 0;
	int bound;

	if (wsi->a.vhost == vh)
		return 0;

	/*
	 * A peer can ask to be rebound to any vhost on a shared listener by
	 * naming it in Host:, SNI or :authority.  If we allow him to name a
	 * vhost the application has already asked to destroy, he is served
	 * out of the dying vhost's config, and his bind count also stops
	 * __lws_vhost_destroy2() ever being reached, ie, he can pin the
	 * destruction off indefinitely.  Refuse the move and leave him on the
	 * vhost he already has (the listening / default one).
	 *
	 * Initial binds (he has no vhost yet) must still be allowed, or he
	 * would be left with no vhost at all... that includes the listen
	 * socket handover inside lws_vhost_destroy1(), which unbinds first
	 * and only ever targets a vhost that is not being destroyed.
	 */
	if (vh->being_destroyed && wsi->a.vhost) {
		lwsl_wsi_info(wsi, "refusing rebind to dying vh %s", vh->name);

		return 1;
	}

	/*
	 * Likewise refuse to move him onto a vhost that requires a verified
	 * client certificate when this connection never presented one, or
	 * presented one that another vhost's CA store verified: the TLS
	 * handshake is not repeated for the vhost he names afterwards.
	 *
	 * A bind from a TLS SNI callback is not such a move: it is still the
	 * handshake being set up, on the vhost whose certificate and
	 * client-cert policy the rest of that handshake will use, so TLS
	 * itself enforces the requirement and no cert has been asked for yet.
	 */
	if (!tls_hs && wsi->a.vhost && lws_vhost_rebind_mtls_refused(wsi, vh))
		return 1;

	lws_context_lock(vh->context, __func__); /* ---------- context { */

	/* nor may he take a protocol of the vhost he is leaving with him */
	if (lws_vhost_rebind_protocol(vh, wsi, &np)) {
		lws_context_unlock(vh->context); /* } context ---------- */

		return 1;
	}

	/*
	 * If he was bound to a different vhost before, we have to give back
	 * the count we were holding on that one first... otherwise a peer
	 * that makes us rebind (by naming another vhost on a shared listener
	 * with Host:, SNI or :authority) leaks a count on the vhost we are
	 * leaving, for every connection, and that vhost can then never
	 * complete its destruction.
	 */

	/*
	 * His same_vh_protocol list node, if he is on one, is linked into an
	 * owner inside the *old* vhost's same_vh_protocol_owner array, which
	 * is freed along with that vhost.  Nothing else on the rebind path
	 * touches it, so we must take him off it here, before the unbind can
	 * destroy the vhost holding it.
	 *
	 * If he takes the new vhost's protocol of the same name, note it so we
	 * can relink him there below and lws_callback_on_writable_all_protocol_
	 * vhost() still finds him; otherwise leave him detached and the next
	 * lws_bind_protocol() places him.
	 */

	if (!lws_dll2_is_detached(&wsi->same_vh_protocol)) {
		if (np && wsi->a.protocol && wsi->a.protocol->name &&
		    np->name && !strcmp(np->name, wsi->a.protocol->name))
			p = np;

		if (wsi->a.vhost)
			lws_same_vh_protocol_remove(wsi);
		else
			/*
			 * Some callers (tls SNI, jit-trust redirect) already
			 * unbound him from his old vhost themselves; we can no
			 * longer reach that vhost to take its lock, but we must
			 * still unlink him from its array
			 */
			lws_dll2_remove(&wsi->same_vh_protocol);
	}

	/* the protocol lws_vhost_rebind_protocol() decided he takes */

	if (np)
		wsi->a.protocol = np;

#if defined(LWS_WITH_CLIENT)
	/*
	 * His place in the old vhost's list of client connections others may
	 * join is also inside the old vhost.  It offers a connection made,
	 * and verified, under that vhost, so it is not carried over to the
	 * new one: he just stops being offered.  Anyone already queued on him
	 * stays queued, that list is his own.
	 */
	if (!lws_dll2_is_detached(&wsi->dll_cli_active_conns)) {
		if (wsi->a.vhost)
			lws_vhost_lock(wsi->a.vhost);
		lws_dll2_remove(&wsi->dll_cli_active_conns);
		if (wsi->a.vhost)
			lws_vhost_unlock(wsi->a.vhost);
	}
#endif

	/*
	 * A server-side wsi takes its retry / idle policy from the vhost he
	 * was accepted on, the listener's (lws_create_new_server_wsi()).
	 * When he is moved to the vhost he named (SNI, Host:, :authority), he
	 * must be held to that vhost's policy instead, or eg, a CONNECT
	 * tunnel matched on a name-based vhost gets the listener's validity
	 * limits, and none at all if the listener opted out of validity.
	 *
	 * Only a policy he inherited from the vhost he is leaving moves: one
	 * given to him explicitly stays.  Client wsis keep theirs too, it
	 * comes from the connect info or the context default, never from the
	 * vhost.  Note it before the unbind, which may free the old vhost.
	 */
	if (wsi->a.vhost && !lwsi_role_client(wsi))
		old_rbo = wsi->a.vhost->retry_policy;

	if (wsi->a.vhost)
		__lws_vhost_unbind_wsi(wsi); /* req cx lock, takes vh lock */

	wsi->a.vhost = vh;

	if (old_rbo && wsi->retry_policy == old_rbo &&
	    vh->retry_policy != old_rbo) {
		wsi->retry_policy = vh->retry_policy;
		policy_moved = 1;
	}

#if defined(LWS_WITH_TLS_JIT_TRUST)
	if (!vh->count_bound_wsi && vh->grace_after_unref) {
		lwsl_wsi_info(wsi, "in use");
		/*
		 * vh->sul_unref always lives on pt[0]'s sul list (see
		 * lws_tls_jit_trust_vh_start_grace()) but we may be called
		 * from any pt
		 */
		lws_sul_cancel_tsi(vh->context, 0, &vh->sul_unref);
	}
#endif

	/* the count is only stable under the lock: other pts bind too */
	bound = ++vh->count_bound_wsi;

	/* relink him on the new vhost's equivalent protocol, if there is one */

	if (p && vh->same_vh_protocol_owner)
		lws_same_vh_protocol_insert(wsi, (int)(p - vh->protocols));

	lws_context_unlock(vh->context); /* } context ---------- */

	/*
	 * If his validity timer is already running, it was set under the old
	 * policy: restart it under the new one, or stop it if the new vhost
	 * has no validity hangup.  sul_validity has other users on some
	 * roles (eg, the listener's accept pause), so only touch it when it
	 * is the validity timer.
	 */
	if (policy_moved && wsi->sul_validity.cb == lws_validity_cb &&
	    !lws_dll2_is_detached(&wsi->sul_validity.list)) {
		if (wsi->retry_policy &&
		    wsi->retry_policy->secs_since_valid_hangup)
			_lws_validity_confirmed_role(wsi);
		else
			lws_sul_cancel(&wsi->sul_validity);
	}

	lwsl_wsi_debug(wsi, "vh %s: wsi %s/%s, count_bound_wsi %d\n", vh->name,
			wsi->role_ops ? wsi->role_ops->name : "none",
			wsi->a.protocol ? wsi->a.protocol->name : "none",
			bound);
	assert(bound > 0);
	(void)bound;

	return 0;
}

int lws_vhost_bind_wsi(struct lws_vhost *vh, struct lws *wsi) {
	return _lws_vhost_bind_wsi(vh, wsi, 0);
}

#if defined(LWS_WITH_TLS)

/*
 * Bind from inside a TLS SNI callback, ie, while the handshake this vhost was
 * just selected for is still being set up.
 *
 * We record which vhost's client-cert CA store is going to verify his cert
 * whether or not the bind itself is allowed (the handshake uses that vhost's
 * policy either way), and note it when he did end up bound, so the
 * post-accept ctx-to-vhost adaptation knows the SNI callback already placed
 * him authoritatively and leaves him alone.
 */

void lws_vhost_bind_wsi_sni(struct lws_vhost *vh, struct lws *wsi) {
	/* the session recorded the CA already (lws_tls_sni_bind()) */
	if (!_lws_vhost_bind_wsi(vh, wsi, 1))
		wsi->sni_vh_bound = 1;
}
#endif

/* req cx lock... acquires vh lock */
void __lws_vhost_unbind_wsi(struct lws *wsi) {
	struct lws_vhost *vh = wsi->a.vhost;

	if (!vh)
		return;

	lws_context_assert_lock_held(wsi->a.context);

	lws_vhost_lock(vh);

	assert(vh->count_bound_wsi > 0);
	vh->count_bound_wsi--;

#if defined(LWS_WITH_TLS_JIT_TRUST)
	if (!vh->count_bound_wsi && vh->grace_after_unref)
		lws_tls_jit_trust_vh_start_grace(vh);
#endif

	lwsl_wsi_debug(wsi, "vh %s: count_bound_wsi %d", vh->name,
			vh->count_bound_wsi);

	lws_vhost_unlock(vh);

	if (!vh->count_bound_wsi && vh->being_destroyed)
		/*
		 * We have closed all wsi that were bound to this vhost
		 * by any pt: nothing can be servicing any wsi belonging
		 * to it any more.
		 *
		 * Finalize the vh destruction... must drop vh lock
		 */
		__lws_vhost_destroy2(vh);

	wsi->a.vhost = NULL;
}

struct lws *lws_get_network_wsi(struct lws *wsi) {
	if (!wsi)
		return NULL;

#if defined(LWS_WITH_HTTP2) || defined(LWS_ROLE_MQTT) || defined(LWS_ROLE_QUIC)
	if (!wsi->mux_substream
#if defined(LWS_WITH_CLIENT)
			&& !wsi->client_mux_substream
#endif
	   )
		return wsi;

	/*
	 * A quic connection on the server side hangs off the udp listener as
	 * one of its mux children, so the listener can hand it its packets:
	 * the listener is the connection's parent but not its network
	 * connection, and stamping or closing "the network wsi" of an h3
	 * stream must land on the connection.  Stop below a listener.
	 *
	 * The listener's listen_list can't tell us: a vhost or context
	 * destroy takes it off the vhost's list before its children close.
	 */
	while (wsi->mux.parent_wsi
#if defined(LWS_WITH_SERVER) && defined(LWS_ROLE_QUIC)
	       && !wsi->mux.parent_wsi->mux_listener
#endif
	      )
		wsi = wsi->mux.parent_wsi;
#endif

	return wsi;
}

/*
 * What a read took of the bytes it was offered: the rest is parked on the
 * wsi's buflist for the next pass, or the pass's bytes leave it.  IO's rx
 * pump and a mux role parking a stream's DATA both finish here; the pt's
 * list of wsi holding parked rx is what gives them their pass.
 */
int
lws_buflist_aware_finished_consuming(struct lws *wsi, struct lws_tokens *ebuf,
				     int used, int buffered, const char *hint)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	int m;

	/* it's in the buflist; we didn't use any */

	if (!used && buffered)
		return 0;

	if (used && buffered) {
		if (wsi->buflist) {
			m = (int)lws_buflist_use_segment(&wsi->buflist,
							 (size_t)used);
			if (m)
				return 0;
		}

		lwsl_wsi_info(wsi, "removed from dll_buflist");
		lws_dll2_remove(&wsi->dll_buflist);

		return 0;
	}

	/* any remainder goes on the buflist */

	if (used < ebuf->len && ebuf->len >= 0 && used >= 0) {
		m = lws_buflist_append_segment(&wsi->buflist,
					       ebuf->token + used,
					       (unsigned int)(ebuf->len - used));
		if (m < 0)
			return 1; /* OOM */
		if (m) {
			lwsl_wsi_debug(wsi, "added to rxflow list");
			if (lws_dll2_is_detached(&wsi->dll_buflist))
				lws_dll2_add_head(&wsi->dll_buflist,
					 &pt->dll_buflist_owner);
		}
	}

	return 0;
}

struct lws *
lws_wsi_socket_owner(struct lws *wsi)
{
	wsi = lws_get_network_wsi(wsi);
#if defined(LWS_WITH_SERVER) && defined(LWS_ROLE_QUIC)
	/*
	 * A server-side quic connection has no socket of its own: its
	 * datagrams leave by the udp listener it hangs off, and POLLOUT for
	 * it is asked of the listener's fd
	 */
	if (wsi && wsi->mux.parent_wsi && wsi->mux.parent_wsi->mux_listener)
		return wsi->mux.parent_wsi;
#endif
	return wsi;
}

const struct lws_protocols *lws_vhost_name_to_protocol(struct lws_vhost *vh,
		const char *name) {
	int n;

	for (n = 0; n < vh->count_protocols; n++)
		if (vh->protocols[n].name && !strcmp(name, vh->protocols[n].name))
			return &vh->protocols[n];

	return NULL;
}

int lws_callback_vhost_protocols(struct lws *wsi, int reason, void *in,
		size_t len) {
	int n;

	for (n = 0; n < wsi->a.vhost->count_protocols; n++)
		if (wsi->a.vhost->protocols[n].callback(
					wsi, (enum lws_callback_reasons)reason, NULL, in, len))
			return 1;

	return 0;
}

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
/*
 * We want to inject a fault that makes it feel like the peer hung up on us,
 * or we were otherwise cut off.
 */
void lws_wsi_fault_timedclose_cb(lws_sorted_usec_list_t *s) {
	struct lws *wsi = lws_container_of(s, struct lws, sul_fault_timedclose);

	lwsl_wsi_warn(wsi, "force-closing");
	lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
}
#endif

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
void lws_wsi_fault_timedclose(struct lws *wsi) {
	uint64_t u;

	if (!lws_fi(&wsi->fic, "timedclose"))
		return;

	if (lws_fi_range(&wsi->fic, "timedclose_ms", &u))
		return;

	lwsl_wsi_warn(wsi, "injecting close in %ums", (unsigned int)u);
	lws_sul_schedule(wsi->a.context, wsi->tsi, &wsi->sul_fault_timedclose,
			lws_wsi_fault_timedclose_cb, (lws_usec_t)(u * 1000ull));
}
#endif

/*
 * We need the context lock
 *
 * If we returned a wsi rather than NULL, it is listed on the
 * context->pre_natal_owner list of wild wsi not yet part of
 * a vhost or on the fd list.
 */

struct lws *__lws_wsi_create_with_role(struct lws_context *context, int tsi,
		const struct lws_role_ops *ops,
		lws_log_cx_t *log_cx_template) {
	struct lws_context_per_thread *pt = &context->pt[tsi];
	size_t s = sizeof(struct lws);
	struct lws *wsi;

	assert(tsi >= 0 && tsi < LWS_MAX_SMP);

	lws_context_assert_lock_held(context);

	/* IO's half of it follows it (its created op sets it up) */
	s += context->wsi_io_size;

	wsi = lws_zalloc(s, __func__);

	if (!wsi) {
		lwsl_cx_err(context, "OOM");
		return NULL;
	}

	if (log_cx_template)
		wsi->lc.log_cx = log_cx_template;
	else
		wsi->lc.log_cx = context->log_cx;

	wsi->a.context = context;
	/* IO's half of the object: no transport yet */
	if (context->io_ops && context->io_ops->created)
		context->io_ops->created(wsi);
	lws_role_transition(wsi, 0, LRS_UNCONNECTED, ops);
	wsi->pending_timeout = NO_PENDING_TIMEOUT;
	wsi->a.protocol = NULL;
	wsi->tsi = (char)tsi;
	wsi->a.vhost = NULL;

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	wsi->fic.name = "wsi";
	lws_xos_init(&wsi->fic.xos, lws_xos(&context->fic.xos));
#endif

	lws_fi_inherit_copy(&wsi->fic, &context->fic, "wsi", NULL);

	if (lws_fi(&wsi->fic, "createfail")) {
		lws_dll2_remove(&wsi->pre_natal);
		lws_fi_destroy(&wsi->fic);
		lws_free(wsi);
		return NULL;
	}

	lws_pt_lock(pt, __func__); /* -------------- pt { */
	lws_dll2_add_head(&wsi->pre_natal, &pt->pre_natal_wsi_owner);
	lws_pt_unlock(pt); /* } pt --------------- */

	return wsi;
}


int lws_callback_vhost_protocols_vhost(struct lws_vhost *vh, int reason,
		void *in, size_t len) {
	int n;
	struct lws *wsi = lws_zalloc(sizeof(*wsi), "fake wsi");

	if (!wsi)
		return 1;

	wsi->a.context = vh->context;
	wsi->io = vh->context->fake_io; /* no transport */
	/*
	 * This is only a stack-in of a wsi to give the protocol callbacks
	 * something to work with, it's freed below without ever going through
	 * the close path... so bind the vhost directly, like
	 * __lws_vhost_destroy2() does, rather than taking a count on it that
	 * nothing will ever give back
	 */
	wsi->a.vhost = vh;

	for (n = 0; n < wsi->a.vhost->count_protocols; n++) {
		wsi->a.protocol = &vh->protocols[n];
		if (wsi->a.protocol->callback(wsi, (enum lws_callback_reasons)reason, NULL,
					in, len)) {
			lws_free(wsi);
			return 1;
		}
	}

	lws_free(wsi);

	return 0;
}

/* the reasons in an _enable, as opposed to the flags that say what to do */
#define LWS_RXFLOW_REASON_MASK 0xfff

int lws_rx_flow_control(struct lws *wsi, int _enable) {
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	int en = _enable;

	// h2 ignores rx flow control atm
	if (lwsi_role_h2(wsi) || wsi->mux_substream ||
			lwsi_role_h2_ENCAPSULATION(wsi))
		return 0;

	/* rx is paused and resumed per buffer on a busy link: debug, not info */
	lwsl_wsi_debug(wsi, "0x%x", _enable);

	if (!(_enable & LWS_RXFLOW_REASON_APPLIES)) {
		/*
		 * convert user bool style to bitmap style... in user simple
		 * bool style _enable = 0 = flow control it, = 1 = allow rx
		 */
		en = LWS_RXFLOW_REASON_APPLIES | LWS_RXFLOW_REASON_USER_BOOL;
		if (_enable & 1)
			en |= LWS_RXFLOW_REASON_APPLIES_ENABLE_BIT;
	}

	lws_pt_lock(pt, __func__);

	/* any bit set in rxflow_bitmap DISABLEs rxflow control */
	if (en & LWS_RXFLOW_REASON_APPLIES_ENABLE_BIT)
		wsi->rxflow_bitmap = (uint16_t)(wsi->rxflow_bitmap &
					~(en & LWS_RXFLOW_REASON_MASK));
	else
		wsi->rxflow_bitmap = (uint16_t)(wsi->rxflow_bitmap |
					(en & LWS_RXFLOW_REASON_MASK));

	if ((LWS_RXFLOW_PENDING_CHANGE | (!wsi->rxflow_bitmap)) ==
			wsi->rxflow_change_to)
		goto skip;

	wsi->rxflow_change_to = LWS_RXFLOW_PENDING_CHANGE | (!wsi->rxflow_bitmap);

	lwsl_wsi_debug(wsi, "bitmap 0x%x: en 0x%x, ch 0x%x", wsi->rxflow_bitmap, en,
			wsi->rxflow_change_to);

	if (_enable & LWS_RXFLOW_REASON_FLAG_PROCESS_NOW ||
			!wsi->rxflow_will_be_applied) {
		en = __lws_rx_flow_control(wsi);
		lws_pt_unlock(pt);

		return en;
	}

skip:
	lws_pt_unlock(pt);

	return 0;
}

int user_callback_handle_rxflow(lws_callback_function callback_function,
		struct lws *wsi,
		enum lws_callback_reasons reason, void *user,
		void *in, size_t len) {
	int n;

	wsi->rxflow_will_be_applied = 1;
	n = callback_function(wsi, reason, user, in, len);
	wsi->rxflow_will_be_applied = 0;
	if (!n)
		n = __lws_rx_flow_control(wsi);

	return n;
}

int __lws_rx_flow_control(struct lws *wsi) {

	// h2 ignores rx flow control atm
	if (lwsi_role_h2(wsi) || wsi->mux_substream ||
			lwsi_role_h2_ENCAPSULATION(wsi))
		return 0;

	/* if he has children, do those if they were changed */
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&wsi->child_list_owner)) {
		struct lws *wsic = lws_container_of(d, struct lws, sibling_list);

		if (wsic->rxflow_change_to & LWS_RXFLOW_PENDING_CHANGE)
			__lws_rx_flow_control(wsic);
	} lws_end_foreach_dll(d);

	/* there is no pending change */
	if (!(wsi->rxflow_change_to & LWS_RXFLOW_PENDING_CHANGE))
		return 0;

	/* stuff is still buffered, not ready to really accept new input */
	if (lws_buflist_next_segment_len(&wsi->buflist, NULL)) {
		/* get ourselves called back to deal with stashed buffer */
		lws_callback_on_writable(wsi);

	}

	/* now the pending is cleared, we can change rxflow state */

	wsi->rxflow_change_to &= (~LWS_RXFLOW_PENDING_CHANGE) & 3;

	lwsl_wsi_debug(wsi, "rxflow: change_to %d",
			wsi->rxflow_change_to & LWS_RXFLOW_ALLOW);

	/* adjust the pollfd for this wsi */

	if (wsi->rxflow_change_to & LWS_RXFLOW_ALLOW) {
		lwsl_wsi_debug(wsi, "reenable rx");

		if (__lws_io_want_read(wsi, 1)) {
			lwsl_wsi_info(wsi, "fail");
			return -1;
		}
	} else if (__lws_io_want_read(wsi, 0))
		return -1;

	return 0;
}

/* the requests of IO (lws-io-ops.h): __ for callers holding the pt lock */

int
__lws_io_want_write(struct lws *wsi)
{
	return wsi->a.context->io_ops->want_write(wsi);
}

int
__lws_io_want_read(struct lws *wsi, int on)
{
	return wsi->a.context->io_ops->want_read(wsi, on);
}

int
__lws_io_close_transport(struct lws *wsi, int phase)
{
	return wsi->a.context->io_ops->close(wsi, phase);
}

int
lws_io_want_write(struct lws *wsi)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	int n;

	lws_pt_lock(pt, __func__);
	n = __lws_io_want_write(wsi);
	lws_pt_unlock(pt);

	return n;
}

int
lws_io_want_read(struct lws *wsi, int on)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	int n;

	lws_pt_lock(pt, __func__);
	n = __lws_io_want_read(wsi, on);
	lws_pt_unlock(pt);

	return n;
}

/*
 * For a role whose rx policy stopped its reading while its tx was going, a
 * partial send pending (its tx_drained) or an h1 client's request and body
 * (so nothing is generated behind it, and a level-armed POLLIN does not
 * spin): that has all gone, so it reads again.
 * It asks through the io_ops, as the hold did, so an embedder behind them
 * hears it too.  Rx flow control, if the app has it on, keeps it off.
 * Only roles call this, from their own events: IO's service does not know
 * why a role stopped reading, so never starts it again itself.
 */
int
lws_io_read_after_drain(struct lws *wsi)
{
	if (lws_is_flowcontrolled(wsi))
		return 0;

	return lws_io_want_read(wsi, 1);
}

/* a datagram connection's path moved (enum lws_io_path_op) */
int
lws_io_path(struct lws *wsi, int op, const lws_sockaddr46 *peer)
{
	if (!wsi->a.context->io_ops->path)
		return 0; /* the embedder carries no datagram connections */

	return wsi->a.context->io_ops->path(wsi, op, peer);
}

/* the connection goes on as another wsi: its transport moves with it */
int
lws_io_transfer(struct lws *from, struct lws *to)
{
	return from->a.context->io_ops->transfer(from, to);
}

/*
 * sansIO's want_write, as the roles and the app spell it: the role may have
 * something to say about which connection carries the request (a stream's
 * request lands on its mux parent), and then it goes to IO.
 */
int
lws_callback_on_writable(struct lws *wsi)
{
	struct lws *w = wsi;

	if (lwsi_close(wsi) == LCS_SHUTDOWN)
		return 0;

	if (lwsi_skt_unusable(wsi))
		return 0;

	if (lws_rops_fidx(wsi->role_ops, LWS_ROPS_callback_on_writable)) {
		int q = lws_rops_func_fidx(wsi->role_ops,
					   LWS_ROPS_callback_on_writable).
						      callback_on_writable(wsi);
		if (q)
			return 1;
		w = lws_wsi_socket_owner(wsi);
	}

	/* without a transport yet there is nothing to arm: IO says so */
	if (__lws_io_want_write(w))
		return -1;

	return 1;
}

int
lws_callback_on_writable_all_protocol_vhost(const struct lws_vhost *vhost,
				           const struct lws_protocols *protocol)
{
	struct lws *wsi;
	int n;

	if (protocol < vhost->protocols ||
	    protocol >= (vhost->protocols + vhost->count_protocols)) {
		lwsl_vhost_err((struct lws_vhost *)vhost,
			       "protocol %p is not from vhost %p (%p - %p)",
			       protocol, vhost->protocols, vhost,
				  (vhost->protocols + vhost->count_protocols));

		return -1;
	}

	n = (int)(protocol - vhost->protocols);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			lws_dll2_get_head(&vhost->same_vh_protocol_owner[n])) {
		wsi = lws_container_of(d, struct lws, same_vh_protocol);

		assert(wsi->a.protocol &&
		       wsi->a.protocol->callback == protocol->callback &&
		       !strcmp(protocol->name, wsi->a.protocol->name));

		lws_callback_on_writable(wsi);

	} lws_end_foreach_dll_safe(d, d1);

	return 0;
}

int
lws_callback_on_writable_all_protocol(const struct lws_context *context,
				      const struct lws_protocols *protocol)
{
	struct lws_vhost *vhost;
	int n;

	if (!context)
		return 0;

	vhost = lws_vhost_first(context);

	while (vhost) {
		for (n = 0; n < vhost->count_protocols; n++)
			if (protocol->callback ==
			     vhost->protocols[n].callback &&
			    !strcmp(protocol->name, vhost->protocols[n].name))
				break;
		if (n != vhost->count_protocols)
			lws_callback_on_writable_all_protocol_vhost(
				vhost, &vhost->protocols[n]);

		vhost = lws_vhost_next(vhost);
	}

	return 0;
}

const struct lws_protocols *lws_get_protocol(struct lws *wsi) {
	return wsi->a.protocol;
}

LWS_VISIBLE int lws_ensure_user_space(struct lws *wsi) {
	if (!wsi->a.protocol)
		return 0;

	/* allocate the per-connection user memory (if any) */

	if (!wsi->user_space) {
		size_t s = wsi->a.protocol->per_session_data_size;

		if (!s) {
			/*
			 * The callback's answer is an int, and a callback
			 * that fails returns -1: that's a failure, not a
			 * size, or it becomes a SIZE_MAX allocation
			 */
			int r = wsi->a.protocol->callback(wsi,
					LWS_CALLBACK_GET_PSS_SIZE, NULL, NULL, 0);

			if (r < 0) {
				lwsl_wsi_err(wsi, "GET_PSS_SIZE failed");
				return 1;
			}
			s = (size_t)r;
		}

		if (s) {
			wsi->user_space = lws_zalloc(s, "user space");
			if (!wsi->user_space) {
				lwsl_wsi_err(wsi, "OOM");
				return 1;
			}
			/*
			 * Remember how big it is... the size may have come
			 * from LWS_CALLBACK_GET_PSS_SIZE rather than from
			 * protocol->per_session_data_size, and the close path
			 * has to be able to check it for zombie sul
			 */
			wsi->user_space_len = s;
		}
	} else
		lwsl_wsi_debug(wsi, "protocol pss %lu, user_space=%p",
				(long)wsi->a.protocol->per_session_data_size,
				wsi->user_space);
	return 0;
}

void *lws_adjust_protocol_psds(struct lws *wsi, size_t new_size) {
	((struct lws_protocols *)lws_get_protocol(wsi))->per_session_data_size =
		new_size;

	if (lws_ensure_user_space(wsi))
		return NULL;

	return wsi->user_space;
}

int lws_get_tsi(struct lws *wsi) { return (int)wsi->tsi; }

int lws_is_ssl(struct lws *wsi) {
#if defined(LWS_WITH_TLS)
	return wsi->use_ssl & LCCSCF_USE_SSL;
#else
	(void)wsi;
	return 0;
#endif
}

int lws_has_buffered_out(struct lws *wsi) {
	if (wsi->buflist_out) {
		lwsl_info("lws_has_buffered_out: %s has buflist_out\n", lws_wsi_tag(wsi));
		return 1;
	}

#if defined(LWS_ROLE_H2)
	{
		struct lws *nwsi = lws_get_network_wsi(wsi);

		if (nwsi && nwsi->buflist_out) {
			lwsl_info("lws_has_buffered_out: network wsi %s has buflist_out\n", lws_wsi_tag(nwsi));
			return 1;
		}
	}
#endif

#if defined(LWS_ROLE_QUIC)
	if (wsi->quic.qs) {
		struct lws *nwsi = lws_get_network_wsi(wsi);
		struct lws_quic_netconn *qn = nwsi ? nwsi->quic.qn : NULL;
		if (qn) {
			uint64_t sid = wsi->quic.qs->stream_id;
			int i;

			for (i = 0; i < LWS_QUIC_LEVEL_COUNT; i++) {
				lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, qn->pending_tx[i].head) {
					struct lws_quic_tx_frame *f = lws_container_of(d, struct lws_quic_tx_frame, list);
					if (((f->type & 0xf8) == LWS_QUIC_FT_STREAM && f->stream_id == sid) ||
					    (f->type == LWS_QUIC_FT_STREAM_DATA_BLOCKED && f->stream_id == sid)) {
						lwsl_info("lws_has_buffered_out: %s has pending_tx stream/blocked frame on sid %llu\n", lws_wsi_tag(wsi), (unsigned long long)sid);
						return 1;
					}
				} lws_end_foreach_dll_safe(d, d1);

				lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, qn->in_flight[i].head) {
					struct lws_quic_tx_frame *f = lws_container_of(d, struct lws_quic_tx_frame, list);
					if (((f->type & 0xf8) == LWS_QUIC_FT_STREAM && f->stream_id == sid) ||
					    (f->type == LWS_QUIC_FT_STREAM_DATA_BLOCKED && f->stream_id == sid)) {
						lwsl_info("lws_has_buffered_out: %s has in_flight stream/blocked frame on sid %llu\n", lws_wsi_tag(wsi), (unsigned long long)sid);
						return 1;
					}
				} lws_end_foreach_dll_safe(d, d1);
			}
		}
	}
#endif

	return 0;
}

int lws_has_buflist_out(struct lws *wsi) {
	if (wsi->buflist_out)
		return 1;

#if defined(LWS_ROLE_H2)
	{
		struct lws *nwsi = lws_get_network_wsi(wsi);

		if (nwsi && nwsi->buflist_out)
			return 1;
	}
#endif

	return 0;
}

int lws_has_unsent_buffered_out(struct lws *wsi) {
	if (lws_has_buflist_out(wsi))
		return 1;

#if defined(LWS_ROLE_QUIC)
	if (wsi->quic.qs) {
		struct lws *nwsi = lws_get_network_wsi(wsi);
		struct lws_quic_netconn *qn = nwsi ? nwsi->quic.qn : NULL;
		if (qn) {
			uint64_t sid = wsi->quic.qs->stream_id;
			int i;

			for (i = 0; i < LWS_QUIC_LEVEL_COUNT; i++) {
				lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, qn->pending_tx[i].head) {
					struct lws_quic_tx_frame *f = lws_container_of(d, struct lws_quic_tx_frame, list);
					if (((f->type & 0xf8) == LWS_QUIC_FT_STREAM && f->stream_id == sid) ||
					    (f->type == LWS_QUIC_FT_STREAM_DATA_BLOCKED && f->stream_id == sid)) {
						return 1;
					}
				} lws_end_foreach_dll_safe(d, d1);
			}
		}
	}
#endif

	return 0;
}

int lws_partial_buffered(struct lws *wsi) { return lws_has_buflist_out(wsi); }

lws_fileofs_t lws_get_peer_write_allowance(struct lws *wsi) {
	if (!lws_rops_fidx(wsi->role_ops, LWS_ROPS_tx_credit))
		return -1;

	return lws_rops_func_fidx(wsi->role_ops, LWS_ROPS_tx_credit)
		.tx_credit(wsi, LWSTXCR_US_TO_PEER, 0);
}

void lws_wsi_role_transition_ev(struct lws *wsi, enum lwsi_role role,
		enum lwsi_state state,
		const struct lws_role_ops *ops, const char *ev) {
#if (_LWS_ENABLED_LOGS & LLL_DEBUG)
	const char *name = "(unset)";
#endif
	const struct lws_role_ops *old_ops = wsi->role_ops;
	lws_wsi_state_t old = wsi->wsistate;
	enum lws_transport_phase lts = lws_lts_of_lrs((lws_wsi_state_t)state);
	enum lws_carrier_phase lcr = lws_lcr_of_lrs((lws_wsi_state_t)state);

	/*
	 * A transport or carrier handshake state goes in its own bits over
	 * an unconnected live state; UNCONNECTED restarts everything (the
	 * redirect / fallback path); any other live state means the carrier
	 * is established and ends any transport phase
	 */
	if (lts != LTS_NONE)
		wsi->wsistate = (unsigned int)role | LRS_UNCONNECTED |
				((lws_wsi_state_t)lts << LWSI_TRANSPORT_SHIFT);
	else if (lcr != LCR_NONE)
		wsi->wsistate = (unsigned int)role | LRS_UNCONNECTED |
				lws_carrier_bits(lcr);
	else if (((unsigned int)state & LRS_MASK) == LRS_UNCONNECTED)
		wsi->wsistate = (unsigned int)role | (unsigned int)state;
	else
		wsi->wsistate = (unsigned int)role | (unsigned int)state |
				lws_carrier_bits(LCR_ESTABLISHED);

	/*
	 * The transaction attributes are not the role's to reset... except
	 * that a restart to UNCONNECTED is a new connection: the old socket's
	 * unusability and the old transaction's completion stay behind with
	 * it.  (The redirect / fallback pickup used to carry the dead socket's
	 * unusable mark into the new connection, where it silenced
	 * lws_callback_on_writable(): a redirected h2 stream rejoining its
	 * connection never sent its headers.)
	 */
	if (lts != LTS_NONE || lcr != LCR_NONE ||
	    ((unsigned int)state & LRS_MASK) != LRS_UNCONNECTED)
		wsi->wsistate |= old & (LWSIFS_ATTR_MASK | LWSI_CLOSE_MASK);
	/*
	 * ...and neither is the close machine: a role change row that can
	 * fire from a close phase (the ANY-from ALPN and webtransport rows)
	 * must not resurrect a wsi that __lws_close_free_wsi() has entered,
	 * or its re-entrancy guards stop tripping and it can be closed and
	 * freed twice.  Only the restart is a new life.
	 */
	if (ops)
		wsi->role_ops = ops;
	lws_state_hook(wsi, old_ops, old, wsi->role_ops, wsi->wsistate,
			"role_transition", ev);
#if (_LWS_ENABLED_LOGS & LLL_DEBUG)
	if (wsi->role_ops)
		name = wsi->role_ops->name;
	lwsl_wsi_debug(wsi, "wsistate 0x%lx, ops %s", (unsigned long)wsi->wsistate,
			name);
#endif
}

int
lws_wsi_is_mux_nwsi(struct lws *wsi)
{
#if defined(LWS_ROLE_H2)
	if (lwsi_role_h2(wsi) && wsi->h2.h2n)
		return 1;
#endif
#if defined(LWS_ROLE_QUIC) && defined(LWS_ROLE_H3)
	if (wsi->role_ops == &role_ops_quic && wsi->h3.h3n)
		return 1;
#endif
	return 0;
}

int
lws_wsi_client_nwsi_migrated(struct lws *wsi)
{
	if (!lwsi_role_client(wsi) || wsi->mux_substream)
		return 0;
#if defined(LWS_ROLE_QUIC) && defined(LWS_ROLE_H3)
	if (wsi->role_ops == &role_ops_quic)
		return !!wsi->h3.h3n;
#endif
	return lwsi_carrier(wsi) == LCR_ESTABLISHED;
}

/*
 * A wsi's birth: the creator hands in the ops, and there is no event.  Every
 * later role change is a table row, through lws_wsi_event_x().
 */
void lws_role_transition(struct lws *wsi, enum lwsi_role role,
		enum lwsi_state state,
		const struct lws_role_ops *ops) {
	lws_wsi_role_transition_ev(wsi, role, state, ops, NULL);
}

int lws_parse_uri(char *p, const char **prot, const char **ads, int *port,
		const char **path) {
	const char *end;
	char unix_skt = 0;

	/* cut up the location into address, port and path */
	*prot = p;
	while (*p && (*p != ':' || p[1] != '/' || p[2] != '/'))
		p++;
	if (!*p) {
		end = p;
		p = (char *)*prot;
		*prot = end;
	} else {
		*p = '\0';
		p += 3;
	}
	if (*p == '+') /* unix skt */
		unix_skt = 1;

	*ads = p;
	if (!strcmp(*prot, "http") || !strcmp(*prot, "ws"))
		*port = 80;
	else if (!strcmp(*prot, "https") || !strcmp(*prot, "wss"))
		*port = 443;

	if (*p == '[') {
		++(*ads);
		while (*p && *p != ']')
			p++;
		if (*p)
			*p++ = '\0';
	} else
		while (*p && *p != ':' && (unix_skt || *p != '/'))
			p++;

	if (*p == ':') {
		*p++ = '\0';
		*port = atoi(p);
		while (*p && *p != '/')
			p++;
	}
	*path = "/";
	if (*p) {
		*p++ = '\0';
		if (*p)
			*path = p;
	}

	return 0;
}

lws_parse_uri_t *
lws_parse_uri_create(const char *uri)
{
	const char *p = uri;
	int len = (int)strlen(uri);
	lws_parse_uri_t *u;
	char unix_skt = 0;
	char *dest;
	const char *end;

	u = lws_zalloc(sizeof(*u) + (size_t)len + 4, __func__);
	if (!u)
		return NULL;

	dest = (char *)(u + 1);

	/* cut up the location into scheme, port and path */
	end = uri;
	while (*end && (*end != ':' || end[1] != '/' || end[2] != '/'))
		end++;

	u->scheme = dest;
	if (*end) {
		/* scheme */
		int slen = lws_ptr_diff(end, p);
		lws_strncpy(dest, p, (size_t)slen + 1);
		dest += slen + 1;
		p = end + 3;
	} else {
		*dest++ = '\0';
	}

	if (*p == '+')
		unix_skt = 1;

	const char *ads = p;
	if (u->scheme[0]) {
		if (!strcmp(u->scheme, "http") || !strcmp(u->scheme, "ws"))
			u->port = 80;
		else if (!strcmp(u->scheme, "https") || !strcmp(u->scheme, "wss"))
			u->port = 443;
	}

	u->host = dest;
	if (*p == '[') {
		++ads;
		while (*p && *p != ']')
			p++;
		if (*p) {
			int hlen = lws_ptr_diff(p, ads);
			lws_strncpy(dest, ads, (size_t)hlen + 1);
			dest += hlen + 1;
			p++;
		} else {
			int hlen = lws_ptr_diff(p, ads);
			lws_strncpy(dest, ads, (size_t)hlen + 1);
			dest += hlen + 1;
		}
	} else {
		while (*p && *p != ':' && (unix_skt || (*p != '/' && *p != '?')))
			p++;
		int hlen = lws_ptr_diff(p, ads);
		lws_strncpy(dest, ads, (size_t)hlen + 1);
		dest += hlen + 1;
	}

	if (*p == ':') {
		p++;
		u->port = (uint16_t)atoi(p);
		while (*p && *p != '/' && *p != '?')
			p++;
	}

	u->unix_skt = unix_skt;

	u->path = dest;
	if (*p) {
		if (*p == '/') {
			p++;
			if (*p) {
				int plen = lws_ptr_diff(uri + len, p);
				lws_strncpy(dest, p, (size_t)plen + 1);
			} else
				lws_strncpy(dest, "/", 2);
		} else if (*p == '?') {
			/* the ? is kept in the path */
			int plen = lws_ptr_diff(uri + len, p);
			lws_strncpy(dest, p, (size_t)plen + 1);
		}
	} else
		lws_strncpy(dest, "/", 2);

	return u;
}

void
lws_parse_uri_destroy(lws_parse_uri_t **pcuri)
{
	if (*pcuri) {
		lws_free(*pcuri);
		*pcuri = NULL;
	}
}

/* ... */

int lws_get_urlarg_by_name_safe(struct lws *wsi, const char *name, char *buf,
		int len) {
	struct allocated_headers *ah = wsi->stream.ah;
	int sl = (int)strlen(name);
	int fi;

	if (!ah || !len || !sl)
		return -1;

	/*
	 * Walk the URI-args fragment chain directly.  We must match the "name="
	 * prefix without requiring the *whole* "name=value" to fit into the
	 * caller's value-sized buf: lws_hdr_copy_fragment() returns -2 when the
	 * fragment exceeds the buffer it is given, so passing the caller's buf
	 * (commonly sized only for the value, eg a 16-byte buffer for
	 * response_type=code which is 18 bytes) made any such fragment
	 * unmatchable -- it silently read back empty.  Comparing the prefix
	 * against the in-place ah data decouples matching from buf size.
	 */

	fi = ah->frag_index[WSI_TOKEN_HTTP_URI_ARGS];
	while (fi) {
		struct lws_fragments *f = &ah->frags[fi];

		/*
		 * The name has to match the whole arg name, not just be a
		 * prefix of it... otherwise, for a caller that gave the name
		 * without the trailing '=', "?statexyz=evil" would satisfy a
		 * lookup of "state" and synthesize "xyz=evil" as its value,
		 * even though no state= arg was sent at all.
		 */
		if (f->len >= sl &&
				!strncmp((const char *)&ah->data[f->offset],
					 name, (size_t)sl) &&
				(name[sl - 1] == '=' || (int)f->len == sl ||
				 ah->data[f->offset + (ah_data_idx_t)sl] == '=')) {
			ah_data_idx_t vo;	/* value start in ah->data */
			int ol;			/* value length to copy */
			int a_sl = sl;

			/*
			 * If he left off the trailing =, trim the single '='
			 * separator from the result
			 */
			if (name[sl - 1] != '=' && sl < f->len &&
					ah->data[f->offset + (ah_data_idx_t)sl] == '=')
				a_sl++;

			vo = f->offset + (ah_data_idx_t)a_sl;
			ol = (int)f->len - a_sl;
			if (ol >= len)		/* value won't fit caller buf */
				return -2;

			memcpy(buf, &ah->data[vo], (size_t)ol);
			buf[ol] = '\0';

			return ol;
		}
		fi = lws_ah_frag_next(ah, fi);
	}

	return -1;
}

const char *lws_get_urlarg_by_name(struct lws *wsi, const char *name, char *buf,
		int len) {
	int n = lws_get_urlarg_by_name_safe(wsi, name, buf, len);

	return n < 0 ? NULL : buf;
}

/*
 * For a server-side wsi, return a pointer to the request URI stored in the
 * ah, scanning the possible method / URI tokens in a side-effect-free way
 * (unlike lws_http_get_uri_and_method(), which logs on its failure paths).
 * Returns NULL if the wsi has no ah or no request URI is set.  The returned
 * pointer is NUL-terminated and valid while the ah stays attached.
 */
const char *
lws_wsi_request_uri(struct lws *wsi)
{
	static const enum lws_token_indexes tokens[] = {
		WSI_TOKEN_GET_URI,
		WSI_TOKEN_POST_URI,
#if defined(LWS_WITH_HTTP_UNCOMMON_HEADERS) || defined(LWS_HTTP_HEADERS_ALL)
		WSI_TOKEN_OPTIONS_URI,
		WSI_TOKEN_PUT_URI,
		WSI_TOKEN_PATCH_URI,
		WSI_TOKEN_DELETE_URI,
#endif
		WSI_TOKEN_CONNECT,
		WSI_TOKEN_HEAD_URI,
#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3) || defined(LWS_HTTP_HEADERS_ALL)
		WSI_TOKEN_HTTP_COLON_PATH,
#endif
	};
	unsigned int n;

	if (!wsi->stream.ah)
		return NULL;

	for (n = 0; n < LWS_ARRAY_SIZE(tokens); n++)
		if (lws_hdr_total_length(wsi, tokens[n]))
			return lws_hdr_simple_ptr(wsi, tokens[n]);

	return NULL;
}

#if defined(LWS_WITHOUT_EXTENSIONS)

/* we need to provide dummy callbacks for internal exts
 * so user code runs when faced with a lib compiled with
 * extensions disabled.
 */

int lws_extension_callback_pm_deflate(
		struct lws_context *context, const struct lws_extension *ext,
		struct lws *wsi, enum lws_extension_callback_reasons reason, void *user,
		void *in, size_t len) {
	(void)context;
	(void)ext;
	(void)wsi;
	(void)reason;
	(void)user;
	(void)in;
	(void)len;

	return 0;
}

int lws_set_extension_option(struct lws *wsi, const char *ext_name,
		const char *opt_name, const char *opt_val) {
	return -1;
}
#endif

int lws_is_cgi(struct lws *wsi) {
#ifdef LWS_WITH_CGI
	return !!wsi->http.cgi;
#else
	return 0;
#endif
}

const struct lws_protocol_vhost_options *
lws_pvo_search(const struct lws_protocol_vhost_options *pvo, const char *name)
{
	while (pvo) {
		if (!strcmp(pvo->name, name))
			break;

		pvo = pvo->next;
	}

	return pvo;
}

int lws_pvo_get_str(void *in, const char *name, const char **result)
{
	const struct lws_protocol_vhost_options *pv =
		lws_pvo_search((const struct lws_protocol_vhost_options *)in, name);

	if (!pv)
		return 1;

	*result = (const char *)pv->value;

	return 0;
}

const struct lws_protocol_vhost_options *
lws_pmo_search(const struct lws_http_mount *mount, const char *name)
{
	if (!mount)
		return NULL;

	return lws_pvo_search(mount->cgienv, name);
}

int
lws_pmo_get_str(const struct lws_http_mount *mount, const char *name,
		const char **result)
{
	if (!mount)
		return 1;

	return lws_pvo_get_str((void *)mount->cgienv, name, result);
}


/*
 * Every protocol of every vhost is called back, on the pt's thread.  Other
 * threads may create and destroy vhosts meanwhile, under the context lock.
 * We don't call back holding it, but each vhost is held while its protocols
 * are called back, by a count of its bound wsi like a real bound wsi's: the
 * vhost, its protocols and its place on the list stay until it drops to 0.
 */
int lws_broadcast(struct lws_context_per_thread *pt, int reason, void *in,
		size_t len) {
	struct lws_context *cx = pt->context;
	lws_fakewsi_def_plwsa(pt);
	struct lws_vhost *v, *next;
	int n, ret = 0;

	lws_fakewsi_prep_plwsa_ctx(cx);
#if !defined(LWS_PLAT_FREERTOS) && LWS_MAX_SMP > 1
	((struct lws *)plwsa)->tsi = (char)(int)(pt - &cx->pt[0]);
#endif

	lws_context_lock(cx, __func__); /* ---------------------- context { */
	v = lws_vhost_first(cx);
	if (v)
		v->count_bound_wsi++;
	lws_context_unlock(cx); /* ------------------------------ } context */

	while (v) {
		const struct lws_protocols *p = v->protocols;

		plwsa->vhost = v; /* not a real bound wsi */

		for (n = 0; n < v->count_protocols; n++) {
			plwsa->protocol = p;
			if (p->callback &&
					p->callback((struct lws *)plwsa, (enum lws_callback_reasons)reason,
						NULL, in, len))
				ret |= 1;
			p++;
		}

		lws_context_lock(cx, __func__); /* -------------- context { */
		next = lws_vhost_next(v);
		if (next)
			next->count_bound_wsi++;
		if (!--v->count_bound_wsi && v->being_destroyed)
			/* it waited for us to finish with it */
			__lws_vhost_destroy2(v);
		lws_context_unlock(cx); /* ---------------------- } context */

		v = next;
	}

	return ret;
}

void *lws_wsi_user(struct lws *wsi) { return wsi->user_space; }

int lws_wsi_tsi(struct lws *wsi) { return wsi->tsi; }

void lws_set_wsi_user(struct lws *wsi, void *data) {
	if (!wsi->user_space_externally_allocated && wsi->user_space)
		lws_free(wsi->user_space);

	wsi->user_space_externally_allocated = 1;
	wsi->user_space = data;
	wsi->user_space_len = 0; /* we don't own it and don't know its size */
}

struct lws *lws_get_parent(const struct lws *wsi) { return wsi->parent; }

struct lws *lws_get_child(const struct lws *wsi)
{
	struct lws_dll2 *d = lws_dll2_get_head(&wsi->child_list_owner);

	return d ? lws_container_of(d, struct lws, sibling_list) : NULL;
}

void *lws_get_opaque_parent_data(const struct lws *wsi) {
	return wsi->opaque_parent_data;
}

void lws_set_opaque_parent_data(struct lws *wsi, void *data) {
	wsi->opaque_parent_data = data;
}

void *lws_get_opaque_user_data(const struct lws *wsi) {
	return wsi->a.opaque_user_data;
}

void lws_set_opaque_user_data(struct lws *wsi, void *data) {
	wsi->a.opaque_user_data = data;
}

/* nothing has been pending on a parent for its child since 2018 */
int lws_get_child_pending_on_writable(const struct lws *wsi) {
	(void)wsi;

	return 0;
}

void lws_clear_child_pending_on_writable(struct lws *wsi) {
	(void)wsi;
}

const char *lws_get_vhost_name(struct lws_vhost *vhost) { return vhost->name; }

int lws_get_vhost_port(struct lws_vhost *vhost) { return vhost->listen_port; }

void *lws_get_vhost_user(struct lws_vhost *vhost) { return vhost->user; }

const char *lws_get_vhost_iface(struct lws_vhost *vhost) {
	return vhost->iface;
}

struct lws_vhost *lws_vhost_get(struct lws *wsi) { return wsi->a.vhost; }

struct lws_vhost *lws_get_vhost(struct lws *wsi) { return wsi->a.vhost; }

const struct lws_protocols *lws_protocol_get(struct lws *wsi) {
	return wsi->a.protocol;
}

#if defined(LWS_WITH_UDP)
#endif

struct lws_context *lws_get_context(const struct lws *wsi) {
	return wsi->a.context;
}

struct lws_log_cx *lwsl_wsi_get_cx(struct lws *wsi) {
	if (!wsi)
		return NULL;

	return wsi->lc.log_cx;
}

#if defined(LWS_WITH_CLIENT)
int _lws_generic_transaction_completed_active_conn(struct lws **_wsi,
		char take_vh_lock) {
	struct lws *wnew, *wsi = *_wsi;

	/*
	 * Are we constitutionally capable of having a queue, ie, we are on
	 * the "active client connections" list?
	 *
	 * If not, that's it for us.
	 */

	if (lws_dll2_is_detached(&wsi->dll_cli_active_conns)) {
		/*
		 * We are not a leader that others can queue on.
		 *
		 * If we are a mux substream, the network connection belongs to
		 * our parent and there is nothing for us to do here.
		 *
		 * But if we own the connection ourselves, eg, an h1 client
		 * whose Host: did not identify the address it dialled and so
		 * could not offer itself as a pipelining target, we must still
		 * idle it the same as a leader with nothing queued.  Otherwise
		 * it is left in LRS_ESTABLISHED with its headers marked as
		 * complete, and the peer closing after our "connection: close"
		 * is handed to the user as RECEIVE_CLIENT_HTTP whose read then
		 * fails, instead of being absorbed by the IDLING path.
		 */
		if (wsi->client_mux_substream)
			return 0; /* no new transaction */

		goto idle;
	}

	/*
	 * With h1 queuing, the original "active client" moves his attributes
	 * like fd, ssl, queue and active client list entry to the next guy in
	 * the queue before closing... it's because the user code knows the
	 * individual wsi and the action must take place in the correct wsi
	 * context.  Note this means we don't truly pipeline headers.
	 *
	 * Trying to keep the original "active client" in place to do the work
	 * of the wsi breaks down when dealing with queued POSTs otherwise; it's
	 * also competing with the real mux child arrangements and complicating
	 * the code.
	 *
	 * For that reason, see if we have any queued child now...
	 */

	if (lws_dll2_is_empty(&wsi->dll2_cli_txn_queue_owner)) {
		/*
		 * Nothing pipelined... we should hang around a bit
		 * in case something turns up... otherwise we'll close
		 */
idle:
		lwsl_wsi_info(wsi, "nothing pipelined waiting");
		lws_wsi_event(wsi, LWS_WSIEV_TXN_COMPLETED);

		lws_set_timeout(wsi, PENDING_TIMEOUT_CLIENT_CONN_IDLE, wsi->keep_warm_secs);

		return 0; /* no new transaction right now */
	}

	/*
	 * We have a queued child wsi we should bequeath our assets to, before
	 * closing ourself
	 */

	if (take_vh_lock)
		lws_vhost_lock(wsi->a.vhost);

	wnew = lws_container_of(lws_dll2_get_head(&wsi->dll2_cli_txn_queue_owner), struct lws,
			dll2_cli_txn_queue);

	assert(wsi != wnew);

	lws_dll2_remove(&wnew->dll2_cli_txn_queue);

	__lws_wsi_remove_from_sul(wsi);

	/*
	 * The socket, its place in the loop and its tls session go to wnew;
	 * IO closes wsi's if it cannot take them, and we bail
	 */
#if defined(LWS_WITH_TLS)
	/* what the connection asked for goes with it (the join test reads it) */
	wnew->use_ssl = wsi->use_ssl;
#endif
	if (lws_io_transfer(wsi, wnew))
		goto bail;

	/* take over his copy of his endpoint as an active connection */

	if (!wnew->cli_hostname_copy && wsi->cli_hostname_copy) {
		wnew->cli_hostname_copy = wsi->cli_hostname_copy;
		wsi->cli_hostname_copy = NULL;
	}
	/*
	 * wnew keeps its own keep_warm_secs: how long a connection stays warm
	 * after a transaction is the choice of the request that made it
	 */

	/*
	 * selected queued guy now replaces the original leader on the
	 * active client conn list
	 */

	lws_dll2_remove(&wsi->dll_cli_active_conns);
	lws_dll2_add_tail(&wnew->dll_cli_active_conns,
			&wsi->a.vhost->dll_cli_active_conns_owner);

	/* move any queued guys to queue on new active conn */

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			lws_dll2_get_head(&wsi->dll2_cli_txn_queue_owner)) {
		struct lws *ww = lws_container_of(d, struct lws, dll2_cli_txn_queue);

		lws_dll2_remove(&ww->dll2_cli_txn_queue);
		lws_dll2_add_tail(&ww->dll2_cli_txn_queue, &wnew->dll2_cli_txn_queue_owner);
	}
	lws_end_foreach_dll_safe(d, d1);

	if (take_vh_lock)
		lws_vhost_unlock(wsi->a.vhost);

	/*
	 * The original leader who passed on all his powers already can die...
	 * in the call stack above us there are guys who still want to touch
	 * him, so have him die next time around the event loop, not now.
	 */

	/* waive the connection error report, so the close doesn't make one */
	lws_wsi_event(wsi, LWS_WSIEV_CONN_FAILED);
	lws_set_timeout(wsi, 1, LWS_TO_KILL_ASYNC);

	/* after the first one, they can only be coming from the queue */
	wnew->transaction_from_pipeline_queue = 1;

	lwsl_wsi_info(wsi, " pipeline queue passed -> %s", lws_wsi_tag(wnew));

	*_wsi = wnew; /* inform caller we swapped */

	return 1; /* new transaction */

bail:
	/*
	 * wnew goes back where it was, at the head of the queue: the leader
	 * could not hand its connection on, so it is closed by the caller, and
	 * its close takes the queued transactions with it, each told its
	 * connection failed.  Off the queue and on no list, wnew would have
	 * waited forever
	 */
	lws_dll2_add_head(&wnew->dll2_cli_txn_queue,
			  &wsi->dll2_cli_txn_queue_owner);

	/* we must not return holding the vhost lock */
	if (take_vh_lock)
		lws_vhost_unlock(wsi->a.vhost);

	return -1;
}
#endif

int LWS_WARN_UNUSED_RESULT lws_raw_transaction_completed(struct lws *wsi) {
	if (lws_has_buffered_out(wsi)) {
		/*
		 * ...so he tried to send something large, but it went out
		 * as a partial, but he immediately called us to say he wants
		 * to close the connection.
		 *
		 * Defer the close until the last part of the partial is sent.
		 *
		 */

		lwsl_wsi_debug(wsi, "deferring due to partial");
		/*
		 * Only a live connection is to close later, and only that
		 * is given the flush's deadline: one whose close is already
		 * under way flushes as part of it, under the close's own
		 * deadline (a ws close waiting for its ack, say), which must
		 * not be put off from here
		 */
		if (lwsi_close(wsi) == LCS_NONE) {
			lws_wsi_event(wsi, LWS_WSIEV_CLOSE_WHEN_FLUSHED);
			lws_set_timeout(wsi,
					PENDING_FLUSH_STORED_SEND_BEFORE_CLOSE,
					5);
		}
		lws_callback_on_writable(wsi);

		return 0;
	}

	return -1;
}

/*
 * The second half of a protocol bind: wsi->a.protocol is the protocol being
 * bound, and any user_space it has is the one it is being bound with.  Make
 * sure it has one, put the wsi on the vhost's list for the protocol, and tell
 * the protocol with its BIND callback.  From here the protocol is owed its
 * DROP callback before the user_space is freed.
 */

static int
lws_bind_protocol_attach(struct lws *wsi)
{
	const struct lws_protocols *p = wsi->a.protocol,
				   *vp = wsi->a.vhost->protocols, *vpo;

	if (lws_ensure_user_space(wsi))
		return 1;

	if (p > vp && p < &vp[wsi->a.vhost->count_protocols])
		lws_same_vh_protocol_insert(wsi, (int)(p - vp));
	else {
		int n = wsi->a.vhost->count_protocols;
		int hit = 0;

		vpo = vp;

		while (n--) {
			if (p->name && vp->name && !strcmp(p->name, vp->name)) {
				hit = 1;
				lws_same_vh_protocol_insert(wsi, (int)(vp - vpo));
				break;
			}
			vp++;
		}
		if (!hit)
			lwsl_err("%s: %p is not in vhost '%s' protocols list\n", __func__, p,
					wsi->a.vhost->name);
	}

	if (wsi->a.protocol->callback(
				wsi, wsi->role_ops->protocol_bind_cb[!!lwsi_role_server(wsi)],
				wsi->user_space, NULL, 0))
		return 1;

	wsi->protocol_bind_balance = 1;

	return 0;
}

int lws_bind_protocol(struct lws *wsi, const struct lws_protocols *p,
		const char *reason) {
	//	if (wsi->a.protocol == p)
	//		return 0;

	if (wsi->a.protocol && wsi->protocol_bind_balance) {
		wsi->a.protocol->callback(
				wsi, wsi->role_ops->protocol_unbind_cb[!!lwsi_role_server(wsi)],
				wsi->user_space, (void *)reason, 0);
		wsi->protocol_bind_balance = 0;
	}
	if (!wsi->user_space_externally_allocated) {
		lws_free_set_NULL(wsi->user_space);
		wsi->user_space_len = 0;
	}

	lws_same_vh_protocol_remove(wsi);

	wsi->a.protocol = p;
	if (!p)
		return 0;

	return lws_bind_protocol_attach(wsi);
}

/*
 * A wsi can be given its protocol by assignment rather than by
 * lws_bind_protocol(): an http server connection is on its vhost's default
 * protocol from accept, and an h2 stream on protocols[0] from its creation,
 * neither bound, and any user_space allocated for them meanwhile has had no
 * BIND callback.  When such a wsi starts to be served, bind the protocol it
 * already has, keeping that user_space rather than freeing it: whatever it
 * holds is the user's, and the protocol is told of it by BIND now, so that it
 * is owed the matching DROP before lws frees it, as for any bind.
 *
 * Nothing is done for a wsi that is already bound, or that has no protocol.
 */

int
lws_bind_protocol_assigned(struct lws *wsi)
{
	if (!wsi->a.protocol || wsi->protocol_bind_balance)
		return 0;

	return lws_bind_protocol_attach(wsi);
}

void lws_http_close_immortal(struct lws *wsi) {
	struct lws *nwsi;

	/*
	 * This must accept exactly what lws_mux_mark_immortal() accepts, or a
	 * substream that was marked immortal on the client_mux_substream test
	 * alone never gives back the nwsi's immortal_substream_count, and the
	 * nwsi can then never have an idle keepalive timeout applied again
	 */
	if (!wsi->mux_substream
#if defined(LWS_WITH_CLIENT)
			&& !wsi->client_mux_substream
#endif
	   )
		return;

	if (!wsi->mux_stream_immortal)
		/* nothing to give back */
		return;

	wsi->mux_stream_immortal = 0;

	nwsi = lws_get_network_wsi(wsi);
	lwsl_wsi_debug(wsi, "%s (%d)", lws_wsi_tag(nwsi),
			nwsi->immortal_substream_count);
	assert(nwsi->immortal_substream_count);
	nwsi->immortal_substream_count--;
	if (!nwsi->immortal_substream_count)
		/*
		 * since we closed the only immortal stream on this nwsi, we
		 * need to reapply a normal timeout regime to the nwsi
		 */
		lws_set_timeout(nwsi, PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE,
				lws_wsi_keepalive_timeout_eff(nwsi));
}

void lws_mux_mark_immortal(struct lws *wsi) {
	struct lws *nwsi;

	lws_set_timeout(wsi, NO_PENDING_TIMEOUT, 0);

	if (!wsi->mux_substream
#if defined(LWS_WITH_CLIENT)
			&& !wsi->client_mux_substream
#endif
	   ) {
		// lwsl_wsi_err(wsi, "not mux substream");
		return;
	}

	if (wsi->mux_stream_immortal)
		/* only need to handle it once per child wsi */
		return;

	nwsi = lws_get_network_wsi(wsi);
	if (!nwsi)
		return;

	lwsl_wsi_debug(wsi, "%s (%d)\n", lws_wsi_tag(nwsi),
			nwsi->immortal_substream_count);

	wsi->mux_stream_immortal = 1;
	assert(nwsi->immortal_substream_count < 255); /* largest count */
	 nwsi->immortal_substream_count++;
	if (nwsi->immortal_substream_count == 1)
		lws_set_timeout(nwsi, NO_PENDING_TIMEOUT, 0);
}

int lws_http_mark_sse(struct lws *wsi) {
	if (!wsi)
		return 0;

	lws_http_headers_detach(wsi);
	lws_mux_mark_immortal(wsi);

	/*
	 * No more requests on this stream, so no header table: see the h1
	 * rx policy and rx op
	 */
	wsi->http_carries_sse = 1;

	return 0;
}

#if defined(LWS_WITH_CLIENT)

const char *lws_wsi_client_stash_item(struct lws *wsi, int stash_idx,
		int hdr_idx) {
	/* try the generic client stash */
	if (wsi->stash)
		return wsi->stash->cis[stash_idx];

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	/* if not, use the ah stash if applicable */
	return lws_hdr_simple_ptr(wsi, (enum lws_token_indexes)hdr_idx);
#else
	return NULL;
#endif
}
#endif

int lws_wsi_keepalive_timeout_eff(struct lws *wsi) {
	int ds = wsi->a.vhost->keepalive_timeout;

#if defined(LWS_WITH_SERVER)
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	if (wsi->http.mount_specific_keepalive_timeout_secs)
		ds = (int)wsi->http.mount_specific_keepalive_timeout_secs;

	if (wsi->parent &&
			(int)wsi->parent->http.mount_specific_keepalive_timeout_secs > ds)
		ds = (int)wsi->parent->http.mount_specific_keepalive_timeout_secs;
#endif
#endif

	if (!ds)
		ds = 31;

	// lwsl_wsi_notice(wsi, "Eff keepalive_timeout %ds ===================\n",
	// ds);

	return ds;
}

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_MQTT) || defined(LWS_ROLE_QUIC)

void lws_wsi_mux_insert(struct lws *wsi, struct lws *parent_wsi,
		uint64_t sid) {
	lwsl_wsi_info(wsi, "par %s: assign sid %llu (curr %llu)", lws_wsi_tag(parent_wsi),
			(unsigned long long)sid, (unsigned long long)wsi->mux.my_sid);

	if (wsi->mux.my_sid && wsi->mux.my_sid != sid)
		assert(0);

	wsi->mux.my_sid = sid;
	wsi->mux.parent_wsi = parent_wsi;
	/* a fresh child takes its parent's role and side */
	if (!wsi->role_ops)
		lws_wsi_event(wsi, LWS_WSIEV_MUX_INSERTED);

#if defined(LWS_WITH_PEER_LIMITS)
	if (parent_wsi->peer && !wsi->peer) {
		wsi->peer = parent_wsi->peer;
		lws_context_lock(wsi->a.context, "mux peer child adopt");
		wsi->peer->count_wsi++;
		wsi->peer->total_wsi++;
		lws_context_unlock(wsi->a.context);
	}
#endif

	/* new guy becomes the head child of the parent's mux child list */
	lws_dll2_add_head(&wsi->mux.sibling_list, &parent_wsi->mux.child_list_owner);
}

/*
 * A stream is busy while it has a timeout of its own running: something is
 * in progress on it, eg, a response is being prepared, and that timeout
 * bounds how long it can stay busy.
 */
int lws_wsi_mux_has_busy_child(struct lws *parent_wsi) {
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&parent_wsi->mux.child_list_owner)) {
		struct lws *wsi = lws_container_of(d, struct lws, mux.sibling_list);
		if (!lws_dll2_is_detached(&wsi->sul_timeout.list))
			return 1;
	}
	lws_end_foreach_dll(d);

	return 0;
}

struct lws *lws_wsi_mux_from_id(struct lws *parent_wsi, unsigned int sid) {
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&parent_wsi->mux.child_list_owner)) {
		struct lws *wsi = lws_container_of(d, struct lws, mux.sibling_list);
		if ((unsigned int)wsi->mux.my_sid == sid)
			return wsi;
	}
	lws_end_foreach_dll(d);

	return NULL;
}

void lws_wsi_mux_dump_children(struct lws *wsi) {
#if defined(_DEBUG) && (_LWS_ENABLED_LOGS & LLL_INFO)
	struct lws *parent;

	if (!wsi->mux.parent_wsi)
		return;

	parent = wsi->mux.parent_wsi;

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&parent->mux.child_list_owner)) {
		struct lws *w = lws_container_of(d, struct lws, mux.sibling_list);
		lwsl_wsi_info(wsi, "   \\---- child %s %s\n",
				w->role_ops ? w->role_ops->name : "?", lws_wsi_tag(w));
	}
	lws_end_foreach_dll(d);
#endif
}

void lws_wsi_mux_close_children(struct lws *wsi, int reason) {

	if(lws_dll2_is_empty(&wsi->mux.child_list_owner))
		return;

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&wsi->mux.child_list_owner)) {
		struct lws *w = lws_container_of(d, struct lws, mux.sibling_list);

		lwsl_wsi_info(w, "   closing child");
		lwsi_set_skt_unusable(w, 1);
		/* his stream ends for the reason its connection did */
		lws_wsi_close_cause_set(w, wsi->close_cause,
					wsi->close_cause_arg);
		__lws_close_free_wsi(w, (enum lws_close_status)reason,
				"mux child recurse");
	}
	lws_end_foreach_dll_safe(d, d1);
}

void lws_wsi_mux_sibling_disconnect(struct lws *wsi) {

	if (!wsi->mux.parent_wsi)
		return;

	lws_dll2_remove(&wsi->mux.sibling_list);
	lwsl_wsi_debug(wsi, " disentangled from mux parent %s",
		       lws_wsi_tag(wsi->mux.parent_wsi));

	wsi->mux.parent_wsi = NULL;
}

#if defined(LWS_WITH_CLIENT)
/* does the client mux connection have a request stream open on it? */
static int
lws_wsi_mux_has_request_stream(struct lws *nwsi)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
#if defined(LWS_ROLE_QUIC)
		struct lws *w = lws_container_of(d, struct lws, mux.sibling_list);

		/* h3's control and qpack streams live as long as the connection */
		if (w->quic.qs && w->quic.qs->is_unidirectional)
			continue;
#endif
		return 1;
	} lws_end_foreach_dll(d);

	return 0;
}

/*
 * A child of a client mux connection closed.  If that was its last request
 * stream and nothing is queued on it, the connection has nothing to do: keep
 * it warm in LRS_IDLING for keep_warm_secs, so a new request to the same
 * destination in that time joins it (lws_vhost_active_conns() raises
 * LWS_WSIEV_CONN_REUSED and drops the timeout) instead of paying for a new
 * tcp + tls connection.  If nothing joins, the timeout closes it.
 */
void
lws_wsi_mux_client_idle_check(struct lws *nwsi)
{
	if (!nwsi || !lwsi_role_client(nwsi) || !lws_wsi_is_mux_nwsi(nwsi) ||
	    lwsi_state(nwsi) != LRS_ESTABLISHED ||
	    lwsi_close_started(nwsi) || lwsi_skt_unusable(nwsi) ||
	    nwsi->a.context->being_destroyed ||
	    !lws_dll2_is_empty(&nwsi->dll2_cli_txn_queue_owner) ||
	    lws_wsi_mux_has_request_stream(nwsi))
		return;

	/*
	 * Nothing may join a connection that is going, eg, after a GOAWAY or
	 * while its CONNECTION_CLOSE goes: keeping it warm for nobody would
	 * replace the deadline its going has set, and leave it open long
	 * after that, if it has one
	 */
	if (nwsi->keepalive_rejected && nwsi->pending_timeout)
		return;

	lwsl_wsi_info(nwsi, "last stream closed, keeping warm %ds",
		      (int)nwsi->keep_warm_secs);
	lws_wsi_event(nwsi, LWS_WSIEV_LAST_STREAM_CLOSED);
	lws_set_timeout(nwsi, PENDING_TIMEOUT_CLIENT_CONN_IDLE,
			(int)nwsi->keep_warm_secs);
}

/*
 * Transactions queued on a client mux connection have no deadline of their
 * own while a request stream is open on it: that stream's close is what
 * admits the next, and the app can see the connection progressing through
 * it.  With no request stream open, only the peer raising its stream limit
 * (SETTINGS_MAX_CONCURRENT_STREAMS, h3's MAX_STREAMS) can ever admit the
 * head of the queue.  RFC 9113 allows a limit of 0 "for short durations";
 * a peer that keeps it there, and keeps the connection alive with PINGs,
 * would otherwise park the queue for ever, with nothing told to the app.
 * So while nothing is open the queued transactions carry the connect
 * deadline, armed once (a peer resending the same limit must not refresh
 * it), and if nothing admits them in time they fail to the app as any
 * connect would.  A stream being admitted takes the deadline off those
 * left behind, and sets its own.
 */
void
lws_wsi_mux_queue_deadline(struct lws *nwsi)
{
	int open = lws_wsi_mux_has_request_stream(nwsi);

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&nwsi->dll2_cli_txn_queue_owner)) {
		struct lws *w = lws_container_of(d, struct lws,
						 dll2_cli_txn_queue);

		if (open)
			lws_set_timeout(w, NO_PENDING_TIMEOUT, 0);
		else if (lws_dll2_is_detached(&w->sul_timeout.list))
			lws_set_timeout(w, PENDING_TIMEOUT_AWAITING_CLIENT_HS_SEND,
					(int)nwsi->a.context->timeout_secs);
	} lws_end_foreach_dll(d);
}
#endif

void lws_wsi_mux_dump_waiting_children(struct lws *wsi) {
#if defined(_DEBUG) && (_LWS_ENABLED_LOGS & LLL_INFO)
	lwsl_info("%s: %s: children waiting for POLLOUT service:\n", __func__,
			lws_wsi_tag(wsi));

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&wsi->mux.child_list_owner)) {
		struct lws *w = lws_container_of(d, struct lws, mux.sibling_list);
		lwsl_wsi_info(w, "  %c sid %llu: 0x%x %s %s",
				w->mux.requested_POLLOUT ? '*' : ' ',
				(unsigned long long)w->mux.my_sid,
				lwsi_state(w), w->role_ops->name,
				w->a.protocol ? w->a.protocol->name : "noprotocol");
	}
	lws_end_foreach_dll(d);
#endif
}

int lws_wsi_mux_mark_parents_needing_writeable(struct lws *wsi) {
	struct lws /* *network_wsi = lws_get_network_wsi(wsi), */ *wsi2;
	// int already = network_wsi->mux.requested_POLLOUT;

	/* mark everybody above him as requesting pollout */

	wsi2 = wsi;
	while (wsi2) {
		wsi2->mux.requested_POLLOUT = 1;
		lwsl_wsi_debug(wsi2, "sid %llu, pending writable",
			       (unsigned long long)wsi2->mux.my_sid);
		wsi2 = wsi2->mux.parent_wsi;
	}

	return 0; // already;
}

/*
 * Move the head mux child of parent_wsi to the tail of its sibling list, and
 * clear its requested_POLLOUT.  Returns the moved child (formerly the head),
 * or NULL if there are no children.  This implements the fair-share rotation
 * used by the POLLOUT service loops.
 */
struct lws *lws_wsi_mux_move_child_to_tail(struct lws *parent_wsi) {
	struct lws_dll2 *head;
	struct lws *w;

	head = lws_dll2_get_head(&parent_wsi->mux.child_list_owner);
	if (!head)
		return NULL;

	w = lws_container_of(head, struct lws, mux.sibling_list);

	lws_dll2_remove(&w->mux.sibling_list);
	lws_dll2_add_tail(&w->mux.sibling_list,
			  &parent_wsi->mux.child_list_owner);

	/* clear the waiting for POLLOUT on the guy that was chosen */
	w->mux.requested_POLLOUT = 0;

	return w;
}

/*
 * After a mux parent's POLLOUT pass: if it, or any child, still wants a
 * turn, ask IO for the next one and return 1.  Returns 0 when nothing does,
 * and the caller's handler answers IO with LWS_HP_RET_DROP_POLLOUT so the
 * dispatcher drops POLLOUT: the poll flag is IO's, the answer is the role's.
 * -1 when the request failed.
 */
int lws_wsi_mux_action_pending_writeable_reqs(struct lws *wsi) {
	struct lws *nwsi = lws_wsi_socket_owner(wsi);

	if (wsi->mux.requested_POLLOUT) {
		if (lws_io_want_write(nwsi))
			return -1;
		return 1;
	}

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&wsi->mux.child_list_owner)) {
		struct lws *w = lws_container_of(d, struct lws, mux.sibling_list);

		if (w->mux.requested_POLLOUT) {
			if (lws_io_want_write(nwsi))
				return -1;
			return 1;
		}
	}
	lws_end_foreach_dll(d);

	return 0;
}

int lws_wsi_txc_check_skint(struct lws_tx_credit *txc, int32_t tx_cr) {
	if (tx_cr <= 0) {
		/*
		 * If other side is not able to cope with us sending any DATA
		 * so no matter if we have POLLOUT on our side if it's DATA we
		 * want to send.
		 */

		if (!txc->skint)
			lwsl_info("%s: %p: skint (%d)\n", __func__, txc, (int)tx_cr);

		txc->skint = 1;

		return 1;
	}

	if (txc->skint)
		lwsl_info("%s: %p: unskint (%d)\n", __func__, txc, (int)tx_cr);

	txc->skint = 0;

	return 0;
}

#if defined(_DEBUG)
void lws_wsi_txc_describe(struct lws_tx_credit *txc, const char *at,
		uint64_t sid) {
	lwsl_info("%s: %p: %s: sid %llu: %speer-to-us: %d, us-to-peer: %d\n", __func__,
			txc, at, (unsigned long long)sid, txc->skint ? "SKINT, " : "",
			(int)txc->peer_tx_cr_est, (int)txc->tx_cr);
}
#endif

int lws_wsi_tx_credit(struct lws *wsi, char peer_to_us, int add) {
	if (wsi->role_ops && lws_rops_fidx(wsi->role_ops, LWS_ROPS_tx_credit))
		return lws_rops_func_fidx(wsi->role_ops, LWS_ROPS_tx_credit)
			.tx_credit(wsi, peer_to_us, add);

	return 0;
}

/*
 * Let the protocol know about incoming tx credit window updates if it's
 * managing the flow control manually (it may want to proxy this information)
 */

int lws_wsi_txc_report_manual_txcr_in(struct lws *wsi, int32_t bump) {
	if (!wsi->txc.manual)
		/*
		 * If we don't care about managing it manually, no need to
		 * report it
		 */
		return 0;

	return user_callback_handle_rxflow(wsi->a.protocol->callback, wsi,
			LWS_CALLBACK_WSI_TX_CREDIT_GET,
			wsi->user_space, NULL, (size_t)bump);
}

#if defined(LWS_WITH_CLIENT)

int lws_wsi_mux_apply_queue(struct lws *wsi) {
	/* we have a transaction queue that wants to pipeline */

	lws_context_lock(wsi->a.context, __func__); /* -------------- cx { */
	lws_vhost_lock(wsi->a.vhost);

#if defined(LWS_ROLE_MQTT)
	if (lwsi_role_mqtt(wsi)) {
		struct lws_dll2 *d;

		/*
		 * An adopted mqtt stream hears ESTABLISHED from inside
		 * lws_wsi_mqtt_adopt(), and its user code may close any other
		 * stream still queued here (eg, lws_ss_destroy() closes and
		 * frees its wsi inline).  So nothing is held across it: each
		 * pass takes the queue's head, which it removes, so this ends.
		 */
		while (lwsi_state(wsi) == LRS_ESTABLISHED &&
		       (d = lws_dll2_get_head(&wsi->dll2_cli_txn_queue_owner))) {
			struct lws *w = lws_container_of(d, struct lws,
							 dll2_cli_txn_queue);

			/*
			 * Our own limit on a connection's streams applies: the
			 * rest stay queued until a stream closes and we are
			 * called again (rops_handle_POLLOUT_mqtt())
			 */
			if (lws_wsi_mux_child_count(wsi) + 1 >
			    LWS_MQTT_MAX_CHILDREN)
				break;

			lwsl_wsi_info(w, "cli pipeq to be mqtt");

			/* remove ourselves from client queue */
			lws_dll2_remove(&w->dll2_cli_txn_queue);

			/* attach ourselves as an mqtt stream */
			if (!lws_wsi_mqtt_adopt(wsi, w)) {
				/* nothing was done to it: it waits on */
				lws_dll2_add_head(&w->dll2_cli_txn_queue,
						  &wsi->dll2_cli_txn_queue_owner);
				break;
			}
		}

		goto bail;
	}
#endif

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			lws_dll2_get_head(&wsi->dll2_cli_txn_queue_owner)) {
		struct lws *w = lws_container_of(d, struct lws, dll2_cli_txn_queue);

		lwsl_wsi_notice(wsi, "evaluating queued conn %s (state 0x%x, par role %s)",
				lws_wsi_tag(w), lwsi_state(w), wsi->role_ops ? wsi->role_ops->name : "none");

#if defined(LWS_ROLE_H2)
		if (lwsi_role_h2(wsi) &&
				lwsi_state(w) == LRS_H2_WAITING_TO_SEND_HEADERS) {
			lwsl_wsi_info(w, "cli pipeq to be h2");

			/*
			 * The peer's concurrent stream limit applies: the
			 * rest stay queued until another stream closes, or
			 * the peer raises the limit, and we are called again
			 */
			if (lws_wsi_mux_child_count(wsi) + 1 >
			    wsi->h2.h2n->peer_set.s[H2SET_MAX_CONCURRENT_STREAMS])
				break;

			lws_wsi_event(w, LWS_WSIEV_REQ_ISSUE);

			/* remove ourselves from client queue */
			lws_dll2_remove(&w->dll2_cli_txn_queue);
			lws_set_timeout(w, PENDING_TIMEOUT_AWAITING_CLIENT_HS_SEND,
					(int)wsi->a.context->timeout_secs);

			/*
			 * attach ourselves as an h2 stream.  The adopt can
			 * only fail for want of memory now (the limit was
			 * checked above): w is off the queue and no stream,
			 * so nothing would ever come back for it.  Fail it to
			 * the app, from the event loop: its CONNECTION_ERROR
			 * is user code that may close others on this list
			 */
			if (!lws_wsi_h2_adopt(wsi, w))
				lws_set_timeout(w, PENDING_TIMEOUT_KILLED_BY_PARENT,
						LWS_TO_KILL_ASYNC);
		}
#endif

#if defined(LWS_ROLE_H3)
		if ((wsi->role_ops && (!strcmp(wsi->role_ops->name, "quic") || !strcmp(wsi->role_ops->name, "h3"))) &&
				lwsi_state(w) == LRS_H2_WAITING_TO_SEND_HEADERS) {
			
			if (!lws_wsi_h3_can_adopt(wsi)) {
				lwsl_wsi_notice(wsi, "h3 can_adopt returned false!");
				break;
			}

			lwsl_wsi_notice(w, "cli pipeq to be h3");

			lws_wsi_event(w, LWS_WSIEV_REQ_ISSUE);

			/* remove ourselves from client queue */
			lws_dll2_remove(&w->dll2_cli_txn_queue);
			lws_set_timeout(w, PENDING_TIMEOUT_AWAITING_CLIENT_HS_SEND,
					(int)wsi->a.context->timeout_secs);

			/* attach ourselves as an h3 stream (as for h2 above) */
			if (!lws_wsi_h3_adopt(wsi, w))
				lws_set_timeout(w, PENDING_TIMEOUT_KILLED_BY_PARENT,
						LWS_TO_KILL_ASYNC);
		}
#endif
	}
	lws_end_foreach_dll_safe(d, d1);

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	/* what is still queued waits with, or without, a deadline */
	lws_wsi_mux_queue_deadline(wsi);
#endif

#if defined(LWS_ROLE_MQTT)
bail:
#endif
	lws_vhost_unlock(wsi->a.vhost);
	lws_context_unlock(wsi->a.context); /* } cx --------------  */

	return 0;
}

#endif

#endif

int
lws_callback_as_writeable(struct lws *wsi)
{
	int n, m;

	n = wsi->role_ops->writeable_cb[lwsi_role_server(wsi)];
	// lwsl_wsi_notice(wsi, "lws_callback_as_writeable: cb enum = %d", n);
	m = user_callback_handle_rxflow(wsi->a.protocol->callback,
					wsi, (enum lws_callback_reasons) n,
					wsi->user_space, NULL, 0);

	return m;
}

void
__lws_wsi_remove_from_sul(struct lws *wsi)
{
	/* work handed to us for the wsi is not done once it starts to close */
	lws_pt_handoff_purge(lws_wsi_pt(wsi), wsi, NULL);

	/* a decided close is carried out by sul_timeout: it goes with it */
	wsi->close_decided = 0;
	lws_sul_cancel(&wsi->sul_timeout);
	lws_sul_cancel(&wsi->sul_hrtimer);
	lws_sul_cancel(&wsi->sul_validity);
	/*
	 * The connect machine's timers are IO's: the close's quiesce and
	 * release cancel them, before anything here can free the wsi
	 */
#if defined(LWS_WITH_HTTP_PROXY)
	lws_sul_cancel(&wsi->sul_ws_proxy_est);
#endif
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_sul_cancel(&wsi->sul_fault_timedclose);
#endif
}
static void
lws_validity_cb(lws_sorted_usec_list_t *sul)
{
	struct lws *wsi = lws_container_of(sul, struct lws, sul_validity);
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	const lws_retry_bo_t *rbo = wsi->retry_policy;

	/* one of either the ping or hangup validity threshold was crossed */

	if (wsi->validity_hup) {
		char buf[LWS_PEER_DESC_LEN];
		buf[0] = '\0';
		lws_io_peer_describe(wsi, buf, sizeof(buf),
				     LWS_PEER_DESC_BARE_SINGLE);

		lwsl_wsi_notice(wsi, "VALIDITY TIMEOUT EXPIRED ON (protocol %s, peer %s)! Server is closing connection. (ping=%d, hangup=%d)\n",
			    wsi->a.protocol ? wsi->a.protocol->name : "none", buf,
			    rbo ? rbo->secs_since_valid_ping : 0, rbo ? rbo->secs_since_valid_hangup : 0);
		struct lws_context *cx = wsi->a.context;
		struct lws_context_per_thread *pt = &cx->pt[(int)wsi->tsi];

		lws_context_lock(cx, __func__);
		lws_pt_lock(pt, __func__);
		lws_wsi_close_cause_set(wsi, "no reply to validity ping", 0);
		__lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
				     "validity timeout");
		lws_pt_unlock(pt);
		lws_context_unlock(cx);
		return;
	}

	/* schedule a protocol-dependent ping */

	lwsl_wsi_info(wsi, "scheduling validity check");

	if (lws_rops_fidx(wsi->role_ops, LWS_ROPS_issue_keepalive))
		lws_rops_func_fidx(wsi->role_ops, LWS_ROPS_issue_keepalive).
							issue_keepalive(wsi, 0);

	/*
	 * We arrange to come back here after the additional ping to hangup time
	 * and do the hangup, unless we get validated (by, eg, a PONG) and
	 * reset the timer
	 */

	assert(rbo->secs_since_valid_hangup > rbo->secs_since_valid_ping);

	wsi->validity_hup = 1;
	__lws_sul_insert_us(pt, !!wsi->conn_validity_wakesuspend,
			    &wsi->sul_validity,
			    ((uint64_t)rbo->secs_since_valid_hangup -
				 rbo->secs_since_valid_ping) * LWS_US_PER_SEC);
}

/*
 * The role calls this back to actually confirm validity on a particular wsi
 * (which may not be the original wsi)
 */

void
_lws_validity_confirmed_role(struct lws *wsi)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	const lws_retry_bo_t *rbo = wsi->retry_policy;

	if (!rbo || !rbo->secs_since_valid_hangup)
		return;

	wsi->validity_hup = 0;
	wsi->sul_validity.cb = lws_validity_cb;

	wsi->validity_hup = rbo->secs_since_valid_ping >=
			    rbo->secs_since_valid_hangup;

	lwsl_wsi_info(wsi, "setting validity timer %ds (hup %d)",
			   wsi->validity_hup ? rbo->secs_since_valid_hangup :
					    rbo->secs_since_valid_ping,
			   wsi->validity_hup);

	lws_pt_lock(pt, __func__);
	__lws_sul_insert_us(pt, !!wsi->conn_validity_wakesuspend,
			    &wsi->sul_validity,
			    ((uint64_t)(wsi->validity_hup ?
				rbo->secs_since_valid_hangup :
				rbo->secs_since_valid_ping)) * LWS_US_PER_SEC);
	lws_pt_unlock(pt);
}

/*
 * The issue_keepalive op of the raw roles.  Raw has no ping of its own, so
 * lws never issues one (isvalid 0), and a raw connection is only under a
 * validity policy where lws put it there, a connection taken from an http
 * CONNECT (lws_http_to_raw()): its timer is running.  There the protocol says
 * it saw the connection alive, eg, its own inline PONG, with
 * lws_validity_confirmed(), and that restarts it.  Elsewhere confirming has no
 * timer to restart, as before.
 */
int
_lws_validity_raw_keepalive(struct lws *wsi, int isvalid)
{
	if (isvalid && !lws_dll2_is_detached(&wsi->sul_validity.list))
		_lws_validity_confirmed_role(wsi);

	return 0;
}

void
lws_validity_confirmed(struct lws *wsi)
{
	/*
	 * This may be a stream inside a muxed network connection... leave it
	 * to the role to figure out who actually needs to understand their
	 * validity was confirmed.
	 */
	if (wsi->role_ops &&
	    lws_rops_fidx(wsi->role_ops, LWS_ROPS_issue_keepalive))
		lws_rops_func_fidx(wsi->role_ops, LWS_ROPS_issue_keepalive).
							issue_keepalive(wsi, 1);
}

int
lws_rxflow_cache(struct lws *wsi, unsigned char *buf, size_t n, size_t len)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	uint8_t *buffered;
	size_t blen;
	int ret = LWSRXFC_CACHED, m;

	/* his RX is flowcontrolled, don't send remaining now */
	blen = lws_buflist_next_segment_len(&wsi->buflist, &buffered);
	if (blen) {
		if (buf >= buffered && buf + len <= buffered + blen) {
			size_t used = lws_ptr_diff_size_t(buf, buffered);

			/*
			 * rxflow while we were spilling prev rxflow
			 *
			 * What is before buf in the head segment was used, so
			 * trim that much.  The caller may have been offered only
			 * a slice of the segment (a role's rx policy bounds how
			 * much it is given), so len, what is left of that slice,
			 * does not say where the unused part starts.
			 */
			if (used) {
				lws_buflist_use_segment(&wsi->buflist, used);
				lwsl_wsi_debug(wsi, "trim existing rxflow %d -> %d",
					       (int)blen, (int)(blen - used));
			}

			return LWSRXFC_TRIMMED;
		}
		ret = LWSRXFC_ADDITIONAL;
	}

	/* a new rxflow, buffer it and warn caller */

	lwsl_wsi_debug(wsi, "rxflow append %d", (int)(len - n));
	m = lws_buflist_append_segment(&wsi->buflist, buf + n, len - n);

	if (m < 0)
		return LWSRXFC_ERROR;
	if (m) {
		lwsl_wsi_debug(wsi, "added to rxflow list");;
		if (lws_dll2_is_detached(&wsi->dll_buflist))
			lws_dll2_add_head(&wsi->dll_buflist, &pt->dll_buflist_owner);
	}

	return ret;
}

/*
 * The pt with the fewest fds that has room for another, preferring prefer
 * (if not -1) among the least busy, or -1 if none has room.  Each pt's count
 * is read under its lock, since its own thread changes it: we take them one
 * at a time, so this may be called holding the context lock, or, holding it,
 * a pt lock too
 */

int
lws_get_idlest_tsi(struct lws_context *context, int prefer)
{
	unsigned int lowest = ~0u, c;
	int n = 0, hit = -1;

	for (; n < context->count_threads; n++) {
		lws_pt_lock(&context->pt[n], __func__);
		c = context->pt[n].fds_count;
		lws_pt_unlock(&context->pt[n]);

		lwsl_cx_debug(context, "%u %u\n", c,
				context->fd_limit_per_thread - 1);
		if (c != context->fd_limit_per_thread - 1 &&
		    (c < lowest || (c == lowest && n == prefer))) {
			lowest = c;
			hit = n;
		}
	}

	return hit;
}

struct lws *
lws_create_new_server_wsi(struct lws_vhost *vhost, int fixed_tsi, int group,
			  const char *desc)
{
	struct lws *new_wsi;
	int n = fixed_tsi;

	/*
	 * A wsi is set up, like it is serviced, by its own thread, without
	 * locks: made on a service thread, it is that thread's, if it has
	 * room.  Only from elsewhere, eg, the main thread before or while the
	 * service threads run, does it go on the least busy one (an accept
	 * goes there by its listener handing the fd to that pt's thread,
	 * lws_accept_handoff()).
	 */
	if (n < 0) {
		n = lws_pthread_self_to_tsi(vhost->context);
		if (n >= 0 && vhost->context->pt[n].fds_count ==
				vhost->context->fd_limit_per_thread - 1)
			n = -1;
	}
	if (n < 0)
		n = lws_get_idlest_tsi(vhost->context, -1);

	if (n < 0) {
		lwsl_vhost_err(vhost, "no space for new conn");
		return NULL;
	}

	lws_context_lock(vhost->context, __func__); /* ------- context { */
	new_wsi = __lws_wsi_create_with_role(vhost->context, n, NULL,
					     vhost->lc.log_cx);
	if (new_wsi)
		/*
		 * The tag takes the context lock itself, but we have it
		 * already for the create, so tag him while we hold it.
		 *
		 * Adoption passes its optional fi_wsi_name as desc, usually
		 * NULL... glibc prints a NULL %s as "(null)", but eg, QNX libc
		 * faults on it
		 */
		__lws_lc_tag(vhost->context, &vhost->context->lcg[group],
			     &new_wsi->lc, "%s|%s", vhost->name,
			     desc ? desc : "adopted");
	lws_context_unlock(vhost->context); /* --------------- } context */
	if (new_wsi == NULL) {
		lwsl_vhost_err(vhost, "OOM");
		return NULL;
	}

	lws_wsi_fault_timedclose(new_wsi);

	lws_wsi_event(new_wsi, LWS_WSIEV_SERVER_SIDE);
	new_wsi->tsi = (char)n;
	lwsl_wsi_debug(new_wsi, "joining vh %s, tsi %d",
			vhost->name, new_wsi->tsi);

	lws_vhost_bind_wsi(vhost, new_wsi);
	new_wsi->rxflow_change_to = LWS_RXFLOW_ALLOW;
	new_wsi->retry_policy = vhost->retry_policy;

#ifdef LWS_WITH_TLS
	new_wsi->use_ssl = LWS_SSL_ENABLED(vhost);
#endif

	/*
	 * these can only be set once the protocol is known
	 * we set an un-established connection's protocol pointer
	 * to the start of the supported list, so it can look
	 * for matching ones during the handshake
	 */
	new_wsi->a.protocol = vhost->protocols;
	new_wsi->user_space = NULL;

	/*
	 * outermost create notification for wsi
	 * no user_space because no protocol selection
	 */
	vhost->protocols[0].callback(new_wsi, LWS_CALLBACK_WSI_CREATE, NULL,
				     NULL, 0);

	return new_wsi;
}
