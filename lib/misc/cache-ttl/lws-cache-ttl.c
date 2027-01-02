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

#include <private-lib-core.h>
#include "private-lib-misc-cache-ttl.h"

#include <assert.h>

#if defined(write)
#undef write
#endif

void
lws_cache_clear_matches(lws_dll2_owner_t *results_owner)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(results_owner)) {
		lws_cache_match_t *item = lws_container_of(d, lws_cache_match_t,
							   list);
		lws_dll2_remove(d);
		lws_free(item);
	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * Locking
 *
 * A cache and the levels chained to it are shared by all the service threads
 * when LWS_MAX_SMP > 1, while their expiry / maintenance suls run on the
 * service thread of info.tsi, with that pt's lock held.  So every public api
 * holds the lock of the outermost level of the chain while it works, and the
 * sul callbacks take it too.
 *
 * The chain lock is a leaf lock: nothing else is locked while it is held.  In
 * particular (re)arming or cancelling a sul takes the pt lock, and a sul
 * callback already holds that when it takes ours.  So while locked, levels
 * only note the sul change they want with lws_cache_schedule() or
 * lws_cache_unschedule(), and lws_cache_unlock() applies it after dropping
 * the lock.  The same code path is used without SMP.
 *
 * lws_cache_lock() / lws_cache_unlock() are also exported, so users who keep
 * using a pointer into the cache after the call that returned it can hold
 * the chain lock over that (see the api docs).
 */

static struct lws_cache_ttl_lru *
lws_cache_root(struct lws_cache_ttl_lru *cache)
{
	while (cache->info.parent)
		cache = cache->info.parent;

	return cache;
}

void
lws_cache_base_init(struct lws_cache_ttl_lru *cache,
		    const struct lws_cache_creation_info *info)
{
	cache->info = *info;
#if LWS_MAX_SMP > 1
	lws_mutex_refcount_init(&cache->mr);
#endif
}

void
lws_cache_lock(struct lws_cache_ttl_lru *cache)
{
	struct lws_cache_ttl_lru *root = lws_cache_root(cache);

#if LWS_MAX_SMP > 1
	lws_mutex_refcount_lock(&root->mr, __func__);
#endif
	root->lock_depth++;
}

void
lws_cache_unlock(struct lws_cache_ttl_lru *cache)
{
	struct lws_cache_ttl_lru *root = lws_cache_root(cache), *c,
				 *pend[LWS_CACHE_MAX_LEVELS];
	lws_usec_t at[LWS_CACHE_MAX_LEVELS];
	sul_cb_t cb[LWS_CACHE_MAX_LEVELS];
	int n = 0, m;

	assert(root->lock_depth > 0);

	if (--root->lock_depth) {
		/* only the outermost unlock applies the sul changes */
#if LWS_MAX_SMP > 1
		lws_mutex_refcount_unlock(&root->mr);
#endif
		return;
	}

	/* collect the sul changes the levels want, while still locked */

	for (c = root; c && n < (int)LWS_ARRAY_SIZE(pend); c = c->child) {
		if (!c->sul_pending)
			continue;

		c->sul_pending = 0;
		pend[n] = c;
		cb[n] = c->sul_pending_cb;
		at[n++] = c->sul_pending_at;
	}

#if LWS_MAX_SMP > 1
	lws_mutex_refcount_unlock(&root->mr);
#endif

	for (m = 0; m < n; m++) {
		if (!cb[m]) {
			lws_sul_cancel(&pend[m]->sul);
			continue;
		}

		lwsl_cache("%s: %s schedule %llu\n", __func__,
			   pend[m]->info.name, (unsigned long long)at[m]);

		/* expiries are in the time of the sul's service thread */

		lws_sul_schedule(pend[m]->info.cx, pend[m]->info.tsi,
				 &pend[m]->sul, cb[m], at[m] -
				 lws_cx_now(pend[m]->info.cx, pend[m]->info.tsi));
	}
}

void
lws_cache_schedule(struct lws_cache_ttl_lru *cache, sul_cb_t cb, lws_usec_t e)
{
	cache->sul_pending_cb = cb;
	cache->sul_pending_at = e;
	cache->sul_pending = 1;
}

void
lws_cache_unschedule(struct lws_cache_ttl_lru *cache)
{
	cache->sul_pending_cb = NULL;
	cache->sul_pending = 1;
}

int
lws_cache_write_through(struct lws_cache_ttl_lru *cache,
			const char *specific_key, const uint8_t *source,
			size_t size, lws_usec_t expiry, void **ppay)
{
	struct lws_cache_ttl_lru *levels[LWS_CACHE_MAX_LEVELS], *c = cache;
	int n = 0, r = 0;

	lws_cache_lock(cache); /* ------------------------------ cache { */

	/*
	 * Each level's write replaces any item it already has with this key,
	 * so only the innermost level, which also holds the cached lookup
	 * results that the new item may change, needs an explicit remove.
	 * Removing it from the outer levels first too would mean, eg, the
	 * cookie jar being rewritten twice for every cookie.
	 */

	cache->info.ops->invalidate(cache, specific_key);

	/* starting from L1 */

	do {
		levels[n++] = c;
		c = c->info.parent;
	} while (c && n < (int)LWS_ARRAY_SIZE(levels));

	/* starting from outermost cache level */

	while (n) {
		n--;
		/*
		 * Aggregate the results from all levels, so a level that
		 * refused the item (eg, a backing store payload size cap) is
		 * not hidden by an inner level that accepted it
		 */
		if (!levels[n]->info.ops->write(levels[n], specific_key,
						source, size, expiry, ppay))
			continue;

		r = 1;

		/*
		 * This level refused the new item, but it must not keep
		 * serving the old one either
		 */
		if (levels[n] != cache)
			levels[n]->info.ops->invalidate(levels[n],
							specific_key);
	}

	lws_cache_unlock(cache); /* ----------------------------- } cache */

	return r;
}

/*
 * How long L1 may answer a lookup by itself when the backing store could not
 * be asked, eg, because another process held the cookie jar lock
 */
#define LWS_CACHE_BS_RETRY_US (1 * LWS_US_PER_SEC)

/*
 * Add the unexpired items in L1 that match wildcard_key by the rules of the
 * backing store level, and are not on results_owner already
 */

static int
__lws_cache_lookup_l1(struct lws_cache_ttl_lru *l1,
		      struct lws_cache_ttl_lru *backing,
		      const char *wildcard_key, lws_dll2_owner_t *results_owner)
{
	lws_usec_t now = lws_cx_now(l1->info.cx, l1->info.tsi);
	lws_dll2_owner_t l1_owner;

	memset(&l1_owner, 0, sizeof(l1_owner));

	/*
	 * L1's own wildcard rules may not be the backing store's (eg, the
	 * cookie path match), so take all of L1 and match it ourselves
	 */
	if (l1->info.ops->lookup(l1, "*", &l1_owner)) {
		lws_cache_clear_matches(&l1_owner);
		return 1;
	}

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&l1_owner)) {
		lws_cache_match_t *m = lws_container_of(d, lws_cache_match_t,
							list);
		const char *tag = (const char *)&m[1];
		char dupe = 0;

		lws_dll2_remove(d);

		if (*tag == META_ITEM_LEADING ||
		    (m->expiry && m->expiry <= now) ||
		    backing->info.ops->tag_match(backing, wildcard_key, tag, 1)) {
			lws_free(m);
			continue;
		}

		lws_start_foreach_dll(struct lws_dll2 *, e,
				      lws_dll2_get_head(results_owner)) {
			lws_cache_match_t *i = lws_container_of(e,
						lws_cache_match_t, list);

			if (i->tag_size == m->tag_size &&
			    !strcmp(tag, (const char *)&i[1])) {
				dupe = 1;
				break;
			}
		} lws_end_foreach_dll(e);

		if (dupe) {
			lws_free(m);
			continue;
		}

		lws_dll2_add_tail(&m->list, results_owner);
	} lws_end_foreach_dll_safe(d, d1);

	return 0;
}

/*
 * We want to make a list of unique keys that exist at any cache level
 * matching a wildcard search key.
 *
 * If L1 has a cached version though, we will just use that.
 */

static int
__lws_cache_lookup(struct lws_cache_ttl_lru *cache, const char *wildcard_key,
		   const char *meta_key, const void **pdata, size_t *psize)
{
	struct lws_cache_ttl_lru *l1 = cache;
	lws_dll2_owner_t results_owner;
	lws_usec_t expiry = 0;
	uint8_t *p, *temp;
	size_t sum = 0;
	int n, bs_failed = 0;

	memset(&results_owner, 0, sizeof(results_owner));

	/*
	 * If we have a cached result set in L1 already, return that
	 */

	if (!l1->info.ops->get(l1, meta_key, pdata, psize))
		return 0;

	/*
	 * No, we have to do the actual lookup work in the backing store layer
	 * to get results for this...
	 */

	while (cache->info.parent)
		cache = cache->info.parent;

	if (cache->info.ops->lookup(cache, wildcard_key, &results_owner)) {
		/*
		 * eg, OOM, or the cookie jar is locked by another process,
		 * which we don't wait for.  L1 can still answer for what it
		 * holds, but only briefly: the backing store has to be asked
		 * again soon.
		 */

		lwsl_cache("%s: bs lookup fail\n", __func__);

		lws_cache_clear_matches(&results_owner);
		bs_failed = 1;
	}

	/*
	 * When the backing store could not be asked at all, eg, another
	 * process held the cookie jar lock, L1 may still hold items the
	 * backing store does not: writes L1 accepted while the backing
	 * store was refusing them.  Answer from those, matched with the
	 * rules of the backing store level.  A backing store that did
	 * answer is authoritative, so do not top its results up from L1:
	 * an item it refused, eg, an unsafe cookie name, must not leak
	 * back in from L1.
	 */

	if (bs_failed && l1 != cache &&
	    __lws_cache_lookup_l1(l1, cache, wildcard_key, &results_owner)) {
		lws_cache_clear_matches(&results_owner);
		return 1;
	}

	if (bs_failed) {
		lws_usec_t retry = lws_cx_now(l1->info.cx, l1->info.tsi) +
				   LWS_CACHE_BS_RETRY_US;

		if (!expiry || retry < expiry)
			expiry = retry;
	}

	/*
	 * Scan the results, we want to know how big a payload it needs in
	 * the cache, and we want to know the earliest expiry of any of the
	 * component parts, so the meta cache entry for these results can be
	 * expired when any of the results would expire.
	 */

	lws_start_foreach_dll(struct lws_dll2 *, d, results_owner.head) {
		lws_cache_match_t *m = lws_container_of(d, lws_cache_match_t,
							list);
		sum += 8; /* payload size, name length */
		sum += m->tag_size + 1;

		/*
		 * ...the *earliest*, so the meta entry cannot outlive any of
		 * the components it names
		 */
		if (m->expiry && (!expiry || m->expiry < expiry))
			expiry = m->expiry;

	} lws_end_foreach_dll(d);

	lwsl_cache("%s: results %d, size %d\n", __func__,
		    (int)results_owner.count, (int)sum);

	temp = lws_malloc(sum, __func__);
	if (!temp) {
		lws_cache_clear_matches(&results_owner);
		return 1;
	}

	/*
	 * Fill temp with the serialized results
	 */

	p = temp;
	lws_start_foreach_dll(struct lws_dll2 *, d, results_owner.head) {
		lws_cache_match_t *m = lws_container_of(d, lws_cache_match_t,
							list);

		/* we don't copy the payload in, but take note of its size */
		lws_ser_wu32be(p, (uint32_t)m->payload_size);
		p += 4;
		/* length of the tag name (there is an uncounted NUL after) */
		lws_ser_wu32be(p, (uint32_t)m->tag_size);
		p += 4;

		/* then the tag name, plus the extra NUL */
		memcpy(p, &m[1], m->tag_size + 1);
		p += m->tag_size + 1;

	} lws_end_foreach_dll(d);

	lws_cache_clear_matches(&results_owner);

	/*
	 * Create the right amount of space for an L1 record of these results,
	 * with its expiry set to the earliest of the results, and copy it in
	 * from temp
	 */

	n = l1->info.ops->write(l1, meta_key, temp, sum, expiry, (void **)&p);
	/* done with temp */
	lws_free(temp);

	if (n)
		return 1;

	/* point to the results in L1 */

	*pdata = p;
	*psize = sum;

	return 0;
}

int
lws_cache_lookup(struct lws_cache_ttl_lru *cache, const char *wildcard_key,
		 const void **pdata, size_t *psize)
{
	size_t wkl = strlen(wildcard_key);
	char *meta_key;
	int n;

	/*
	 * The result set is cached in L1 under the whole wildcard key with
	 * META_ITEM_LEADING in front: it must never be cut short, or two
	 * different lookups would share one result set
	 */

	meta_key = lws_malloc(wkl + 2, __func__);
	if (!meta_key)
		return 1;

	meta_key[0] = META_ITEM_LEADING;
	memcpy(&meta_key[1], wildcard_key, wkl + 1);

	lws_cache_lock(cache); /* ------------------------------ cache { */
	n = __lws_cache_lookup(cache, wildcard_key, meta_key, pdata, psize);
	lws_cache_unlock(cache); /* ----------------------------- } cache */

	lws_free(meta_key);

	return n;
}

int
lws_cache_item_get(struct lws_cache_ttl_lru *cache, const char *specific_key,
		   const void **pdata, size_t *psize)
{
	struct lws_cache_ttl_lru *c = cache;
	int n = 1;

	lws_cache_lock(cache); /* ------------------------------ cache { */

	while (c) {
		if (!c->info.ops->get(c, specific_key, pdata, psize)) {
			lwsl_cache("%s: hit\n", __func__);
			n = 0;
			break;
		}

		c = c->info.parent;
	}

	lws_cache_unlock(cache); /* ----------------------------- } cache */

	return n;
}

int
lws_cache_expunge(struct lws_cache_ttl_lru *cache)
{
	struct lws_cache_ttl_lru *c = cache;
	int ret = 0;

	lws_cache_lock(cache); /* ------------------------------ cache { */

	while (c) {
		ret |= c->info.ops->expunge(c);

		c = c->info.parent;
	}

	lws_cache_unlock(cache); /* ----------------------------- } cache */

	return ret;
}

int
lws_cache_item_remove(struct lws_cache_ttl_lru *cache, const char *specific_key)
{
	struct lws_cache_ttl_lru *c = cache;
	int n = 0;

	lws_cache_lock(cache); /* ------------------------------ cache { */

	while (c) {
		if (c->info.ops->invalidate(c, specific_key)) {
			n = 1;
			break;
		}

		c = c->info.parent;
	}

	lws_cache_unlock(cache); /* ----------------------------- } cache */

	return n;
}

uint64_t
lws_cache_footprint(struct lws_cache_ttl_lru *cache)
{
	uint64_t f;

	lws_cache_lock(cache); /* ------------------------------ cache { */
	f = cache->current_footprint;
	lws_cache_unlock(cache); /* ----------------------------- } cache */

	return f;
}

void
lws_cache_debug_dump(struct lws_cache_ttl_lru *cache)
{
#if defined(_DEBUG)
	if (!cache->info.ops->debug_dump)
		return;

	lws_cache_lock(cache); /* ------------------------------ cache { */
	cache->info.ops->debug_dump(cache);
	lws_cache_unlock(cache); /* ----------------------------- } cache */
#endif
}

int
lws_cache_results_walk(lws_cache_results_t *walk_ctx)
{
	size_t tl;

	if (!walk_ctx->size)
		return 1;

	/*
	 * Each result is two 32-bit lengths, the tag and its NUL.  A result
	 * that does not fit in what is left ends the walk: we must not read,
	 * or step the cursor, past the end of the result set.
	 */

	if (walk_ctx->size < 9)
		goto truncated;

	tl = lws_ser_ru32be(walk_ctx->ptr + 4);
	if (tl > walk_ctx->size - 9 || walk_ctx->ptr[8 + tl])
		goto truncated;

	walk_ctx->payload_len = lws_ser_ru32be(walk_ctx->ptr);
	walk_ctx->tag_len = tl;
	walk_ctx->tag = walk_ctx->ptr + 8;

	walk_ctx->ptr += walk_ctx->tag_len + 1 + 8;
	walk_ctx->size -= walk_ctx->tag_len + 1 + 8;

	return 0;

truncated:
	lwsl_err("%s: truncated result set\n", __func__);
	walk_ctx->size = 0;

	return 1;
}

struct lws_cache_ttl_lru *
lws_cache_create(const struct lws_cache_creation_info *info)
{
	assert(info);
	assert(info->ops);
	assert(info->name);
	assert(info->ops->create);

	return info->ops->create(info);
}

void
lws_cache_destroy(struct lws_cache_ttl_lru **_cache)
{
	lws_cache_ttl_lru_t *cache = *_cache;

	if (!cache)
		return;

	assert(cache->info.ops->destroy);

	lws_sul_cancel(&cache->sul);

	/*
	 * Levels may be destroyed in either order: do not leave the other
	 * level of the pair holding a pointer to this one
	 */

	if (cache->child && cache->child->info.parent == cache)
		cache->child->info.parent = NULL;
	if (cache->info.parent && cache->info.parent->child == cache)
		cache->info.parent->child = NULL;

#if LWS_MAX_SMP > 1
	lws_mutex_refcount_destroy(&cache->mr);
#endif

	cache->info.ops->destroy(_cache);
}
