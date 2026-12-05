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
 *
 * handoff.c: work handed to a service thread, to do on its own thread, from
 * any thread.  Neither half's (see READMEs/README.sans-io-split.md): it is
 * queued on the pt like a deadline (sorted-usec-list.c), and done when the
 * pt's event pipe wakes it.
 *
 * Only the thread servicing a wsi may use most apis on it, since that thread
 * changes the wsi without any lock.  A pt's handoffs are on its handoff_owner
 * list, which only its handoff_lock guards.  That lock is a leaf: it is taken
 * after any other lws lock, and nothing is called while it is held, so a
 * thread holding its own mutex, or any lws lock, may queue work.  Then a user
 * mutex that LWS_CALLBACK_CLOSED takes, under the context and pt locks, can
 * also be held while queueing, to keep the wsi from going meanwhile, which
 * would deadlock if queueing took the pt lock.
 *
 * A handoff is about a wsi, purged when the wsi starts to close or is freed,
 * or about a vhost, purged when the vhost starts to be destroyed.  The pt's
 * thread takes them off the list one at a time under the context lock, the
 * lock that wsi are freed and vhosts destroyed under.
 */

#include "private-lib-core.h"

typedef struct lws_handoff {
	lws_dll2_t		list;	/* on pt->handoff_owner */
	struct lws		*wsi;	/* about this wsi, purged with it, or */
	struct lws_vhost	*vh;	/* about this vhost, purged with it */
	lws_pt_handoff_cb_t	cb;	/* internal work, or NULL if ucb */
	lws_pt_handoff_cb_t	drop;	/* NULL, or called if purged instead */
	lws_wsi_handoff_cb_t	ucb;	/* lws_wsi_handoff()'s */
	size_t			len;	/* of the copy after us */
} lws_handoff_t;

/* the copy of the caller's buf follows us, aligned for whatever it holds */
#define LWS_HANDOFF_BUF_OFS	((sizeof(lws_handoff_t) + 7u) & ~(size_t)7u)
#define lws_handoff_buf(_h)	((_h)->len ? \
		(void *)((uint8_t *)(_h) + LWS_HANDOFF_BUF_OFS) : NULL)

/*
 * What a user's handoff counts to the pt's LWS_WSI_HANDOFF_MAX_QUEUED.  lws'
 * own (no ucb) are not limited: they are few, and must not be lost.
 */
#define lws_handoff_user_size(_h) ((_h)->ucb ? \
		LWS_HANDOFF_BUF_OFS + (_h)->len : 0)

/* it has left the pt's list: under handoff_lock */
static void
lws_handoff_unqueued(struct lws_context_per_thread *pt, const lws_handoff_t *h)
{
	pt->handoff_user_queued -= lws_handoff_user_size(h);
}

void
lws_pt_handoff_init(struct lws_context_per_thread *pt)
{
	lws_dll2_owner_clear(&pt->handoff_owner);
	pt->handoff_user_queued = 0;
	lws_mutex_init(pt->handoff_lock);
}

static int
lws_pt_handoff_add(struct lws_context_per_thread *pt, struct lws *wsi,
		   struct lws_vhost *vh, lws_pt_handoff_cb_t cb,
		   lws_pt_handoff_cb_t drop, lws_wsi_handoff_cb_t ucb,
		   const void *buf, size_t len)
{
	struct lws_context *cx = pt->context;
	struct lws *pipe_wsi = pt->pipe_wsi;
	lws_handoff_t *h;

	/*
	 * Without the pipe nothing can wake the thread to do it.  The flag
	 * says the pts are going: as for lws_cancel_service(), producers must
	 * have stopped before the context is destroyed.
	 */
	if (cx->service_no_longer_possible || !pipe_wsi)
		return 1;

	if (len > (size_t)-1 - LWS_HANDOFF_BUF_OFS)
		return 1;

	h = lws_malloc(LWS_HANDOFF_BUF_OFS + len, __func__);
	if (!h)
		return 1;

	memset(h, 0, sizeof(*h));
	h->wsi	= wsi;
	h->vh	= vh;
	h->cb	= cb;
	h->drop	= drop;
	h->ucb	= ucb;
	h->len	= len;
	if (len)
		memcpy((uint8_t *)h + LWS_HANDOFF_BUF_OFS, buf, len);

	if (lws_mutex_lock(pt->handoff_lock)) { /* ++++++++++++ handoff */
		lws_free(h);
		return 1;
	}
	if (lws_handoff_user_size(h) > LWS_WSI_HANDOFF_MAX_QUEUED -
						pt->handoff_user_queued) {
		/* the thread has all it may have waiting for it already */
		lws_mutex_unlock(pt->handoff_lock); /* ----------- handoff */
		lws_free(h);
		return 1;
	}
	pt->handoff_user_queued += lws_handoff_user_size(h);
	lws_dll2_add_tail(&h->list, &pt->handoff_owner);
	lws_mutex_unlock(pt->handoff_lock); /* ------------------- handoff */

	/*
	 * Whether the thread is waiting in its loop or not, it will look.
	 * Waking it is a request of IO's, through the pt's pipe wsi
	 */
	cx->io_ops->wake(pipe_wsi);

	return 0;
}

int
lws_pt_handoff(struct lws_context_per_thread *pt, struct lws *wsi,
	       struct lws_vhost *vh, lws_pt_handoff_cb_t cb,
	       lws_pt_handoff_cb_t drop, const void *buf, size_t len)
{
	assert(cb);

	return lws_pt_handoff_add(pt, wsi, vh, cb, drop, NULL, buf, len);
}

int
lws_wsi_handoff(struct lws *wsi, lws_wsi_handoff_cb_t cb, const void *buf,
		size_t len)
{
	if (!wsi || !cb || (len && !buf))
		return 1;

	/* a wsi's tsi and context are fixed when it is created */
	return lws_pt_handoff_add(lws_wsi_pt(wsi), wsi, NULL, NULL, NULL, cb,
				  buf, len);
}

/*
 * Take off the pt's list what is about wsi (if wsi), or vh (if vh), or with
 * neither, everything.  What is taken off is dropped, after we let go of the
 * lock, since drop may do anything.
 */

void
lws_pt_handoff_purge(struct lws_context_per_thread *pt, struct lws *wsi,
		     struct lws_vhost *vh)
{
	lws_dll2_owner_t gone;

	lws_dll2_owner_clear(&gone);

	if (lws_mutex_lock(pt->handoff_lock)) /* +++++++++++++++++ handoff */
		return;

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&pt->handoff_owner)) {
		lws_handoff_t *h = lws_container_of(d, lws_handoff_t, list);

		if ((!wsi && !vh) || (wsi && h->wsi == wsi) ||
		    (vh && h->vh == vh)) {
			lws_dll2_remove(d);
			lws_handoff_unqueued(pt, h);
			lws_dll2_add_tail(d, &gone);
		}
	} lws_end_foreach_dll_safe(d, d1);

	lws_mutex_unlock(pt->handoff_lock); /* ------------------- handoff */

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&gone)) {
		lws_handoff_t *h = lws_container_of(d, lws_handoff_t, list);

		lws_dll2_remove(d);
		if (h->drop)
			h->drop(pt, h->wsi, lws_handoff_buf(h), h->len);
		lws_free(h);
	} lws_end_foreach_dll_safe(d, d1);
}

void
lws_pt_handoff_purge_vhost(struct lws_vhost *vh)
{
	struct lws_context *cx = vh->context;
	int n;

	for (n = 0; n < cx->count_threads; n++)
		lws_pt_handoff_purge(&cx->pt[n], NULL, vh);
}

/*
 * On the pt's own thread, when its event pipe woke it: do what was queued
 * for it, in order.  Only what was queued before we started: what the work
 * queues gets its own wake.
 */

void
lws_pt_handoff_service(struct lws_context_per_thread *pt)
{
	struct lws_context *cx = pt->context;
	struct lws_dll2 *d;
	uint32_t budget;
	lws_handoff_t *h;

	if (lws_mutex_lock(pt->handoff_lock)) /* +++++++++++++++++ handoff */
		return;
	budget = pt->handoff_owner.count;
	lws_mutex_unlock(pt->handoff_lock); /* ------------------- handoff */

	while (budget--) {
		/*
		 * Under the context lock, nothing can be purging what we take
		 * off: a wsi starts to close, and is freed, and a vhost starts
		 * to be destroyed, under it
		 */
		lws_context_lock(cx, __func__); /* ------------- context { */

		if (lws_mutex_lock(pt->handoff_lock)) { /* +++++++ handoff */
			lws_context_unlock(cx);
			return;
		}
		d = lws_dll2_get_head(&pt->handoff_owner);
		if (d) {
			lws_dll2_remove(d);
			lws_handoff_unqueued(pt, lws_container_of(d,
							lws_handoff_t, list));
		}
		lws_mutex_unlock(pt->handoff_lock); /* ----------- handoff */

		if (!d) {
			lws_context_unlock(cx); /* --------------- } context */
			return;
		}

		h = lws_container_of(d, lws_handoff_t, list);
		if (h->ucb) {
			/*
			 * A user's, about a wsi of ours: only we can free it,
			 * and we are here, so it is still there after we let
			 * go of the lock, which we must not call back holding
			 */
			lws_context_unlock(cx); /* --------------- } context */
			h->ucb(h->wsi, lws_handoff_buf(h), h->len);
		} else {
			h->cb(pt, h->wsi, lws_handoff_buf(h), h->len);
			lws_context_unlock(cx); /* --------------- } context */
		}

		lws_free(h);
	}
}

/* the pt is going: nothing queued for it will be done */

void
lws_pt_handoff_destroy(struct lws_context_per_thread *pt)
{
	lws_pt_handoff_purge(pt, NULL, NULL);
}

void
lws_pt_handoff_lock_destroy(struct lws_context_per_thread *pt)
{
	lws_mutex_destroy(pt->handoff_lock);
}
