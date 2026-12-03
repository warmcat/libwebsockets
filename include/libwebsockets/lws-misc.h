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

#if defined(LWS_WITH_SPAWN)

#if defined(WIN32) || defined(_WIN32)
#else
#include <sys/wait.h>
#include <sys/times.h>
#endif
#endif

#if defined(__OpenBSD__)
#include <sys/siginfo.h>
#endif

/** \defgroup misc Miscellaneous APIs
* ##Miscellaneous APIs
*
* Various APIs outside of other categories
*/
///@{

struct lws_buflist;

/*
 * lws_fragbuf: a large buffer that does not insist on being contiguous
 *
 * A decoder that wants tens of KB in one piece fails on a heap that has the
 * space but not in one run - and on a small target, mixed in with the
 * connections and parsers that are still live, that is the normal state of
 * affairs rather than the exception.
 *
 * Where the consumer can work with the buffer in pieces, this takes the
 * failure of the monolithic allocation as an invitation to try again in
 * smaller ones.  It still asks for the whole thing first, so when the heap
 * can do it nothing is lost: the unit table is then simply a contiguous walk
 * and lws_fragbuf_at() hands back the whole remainder at once.
 *
 * unit_size is the granularity the consumer needs contiguous, eg, a row pitch
 * for image data: a unit is never split across allocations, so
 * lws_fragbuf_unit() always hands back unit_size contiguous bytes.
 *
 * Every unit starts zeroed, whether it came in one piece or many.
 */

typedef struct lws_fragbuf lws_fragbuf_t;

/**
 * lws_fragbuf_create() - allocate units x unit_size, in pieces if it must
 *
 * \param units: how many units
 * \param unit_size: bytes per unit, the granularity kept contiguous
 *
 * Asking for more than one unit at a time is speculative: it takes what the
 * heap has without evicting reclaimable occupants (see lws_reclaim()), and
 * without the footprint reporting the heap ran out.  Only when not even one
 * unit can be had are they asked to give some back.
 *
 * Returns NULL if even the fragmented allocation could not be satisfied.
 */
LWS_VISIBLE LWS_EXTERN lws_fragbuf_t *
lws_fragbuf_create(size_t units, size_t unit_size);

/**
 * lws_fragbuf_destroy() - free it and everything it allocated
 *
 * \param fb: pointer to the fragbuf pointer, cleared on return
 */
/**
 * lws_fragbuf_create_cap() - as above, but never ask for more than cap units
 *
 * \param units: how many units
 * \param unit_size: bytes per unit, the granularity kept contiguous
 * \param cap: largest number of units to ask for in one piece, 0 = no cap
 *
 * The same thing the allocation failure path arrives at by halving, but
 * asked for directly... which is how the fragmented path gets exercised on a
 * host with plenty of memory.
 */
LWS_VISIBLE LWS_EXTERN lws_fragbuf_t *
lws_fragbuf_create_cap(size_t units, size_t unit_size, size_t cap);

LWS_VISIBLE LWS_EXTERN void
lws_fragbuf_destroy(lws_fragbuf_t **fb);

/**
 * lws_fragbuf_unit() - the unit_size contiguous bytes of a unit
 *
 * \param fb: the fragbuf
 * \param unit: which unit
 *
 * One indexed load, whether the buffer ended up in one piece or many.
 */
LWS_VISIBLE LWS_EXTERN uint8_t *
lws_fragbuf_unit(const lws_fragbuf_t *fb, size_t unit);

/**
 * lws_fragbuf_at() - the byte at an offset, and how much follows it in one run
 *
 * \param fb: the fragbuf
 * \param ofs: byte offset from the start
 * \param avail: set to the contiguous bytes available from the result
 *
 * For consumers that walk by byte offset rather than by unit.  For an
 * unfragmented buffer avail is all the rest of it, so the walk is one pass.
 */
LWS_VISIBLE LWS_EXTERN uint8_t *
lws_fragbuf_at(const lws_fragbuf_t *fb, size_t ofs, size_t *avail);

/**
 * lws_fragbuf_pieces() - how many allocations it took (1 = contiguous)
 *
 * \param fb: the fragbuf
 */
LWS_VISIBLE LWS_EXTERN unsigned int
lws_fragbuf_pieces(const lws_fragbuf_t *fb);

/**
 * lws_buflist_append_segment(): add buffer to buflist at head
 *
 * \param head: list head
 * \param buf: buffer to stash
 * \param len: length of buffer to stash
 *
 * Returns -1 on OOM, 1 if this was the first segment on the list, and 0 if
 * it was a subsequent segment.
 */

#define LWS_BUFLIST_OOM_LIMIT (2 * 1024 * 1024)

LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_buflist_append_segment(struct lws_buflist **head, const uint8_t *buf,
			   size_t len);

/**
 * lws_buflist_append_segment_take_ownership(): add buffer to buflist at head
 *
 * \param head: list head
 * \param buf: buffer to stash, must be allocated by lws_malloc
 * \param len: length of buffer to stash
 *
 * Returns -1 on OOM, 1 if this was the first segment on the list, and 0 if
 * it was a subsequent segment. The buflist takes ownership of \p buf and
 * will free it using lws_free() when it is exhausted.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_buflist_append_segment_take_ownership(struct lws_buflist **head, uint8_t *buf, size_t len);

/**
 * lws_buflist_next_segment_len(): number of bytes left in current segment
 *
 * \param head: list head
 * \param buf: if non-NULL, *buf is written with the address of the start of
 *		the remaining data in the segment
 *
 * Returns the number of bytes left in the current segment.  0 indicates
 * that the buflist is empty (there are no segments on the buflist).
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_buflist_next_segment_len(struct lws_buflist **head, uint8_t **buf);

/**
 * lws_buflist_use_segment(): remove len bytes from the current segment
 *
 * \param head: list head
 * \param len: number of bytes to mark as used
 *
 * If len is less than the remaining length of the current segment, the position
 * in the current segment is simply advanced and it returns.
 *
 * If len uses up the remaining length of the current segment, then the segment
 * is deleted and the list head moves to the next segment if any.
 *
 * Returns the number of bytes left in the current segment.  0 indicates
 * that the buflist is empty (there are no segments on the buflist).
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_buflist_use_segment(struct lws_buflist **head, size_t len);

/**
 * lws_buflist_total_len(): Get the total size of the buflist
 *
 * \param head: list head
 *
 * Returns the total number of bytes held on all segments of the buflist
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_buflist_total_len(struct lws_buflist **head);

/**
 * lws_buflist_linear_copy(): copy everything out as one without consuming
 *
 * \param head: list head
 * \param ofs: start offset into buflist in bytes
 * \param buf: buffer to copy linearly into
 * \param len: length of buffer available
 *
 * Returns -1 if len is too small, or bytes copied.  Happy to do partial
 * copies, returns 0 when there are no more bytes to copy.
 */
LWS_VISIBLE LWS_EXTERN int
lws_buflist_linear_copy(struct lws_buflist **head, size_t ofs, uint8_t *buf,
			size_t len);

/**
 * lws_buflist_at(): the byte at an offset, and how much follows it in one run
 *
 * \param head: list head
 * \param ofs: offset into the buflist content in bytes, from the head's
 *	       current position
 * \param avail: set to how many contiguous bytes there are from the result
 *		 in the segment it is in
 *
 * For consumers that keep data in the buflist and read it in place by offset,
 * rather than copying it out: nothing is consumed.  The pointer stays valid
 * until the segment it points into is used up or the buflist is destroyed.
 *
 * Returns NULL, with *avail 0, if ofs is at or past the end of the content.
 */
LWS_VISIBLE LWS_EXTERN const uint8_t *
lws_buflist_at(struct lws_buflist **head, size_t ofs, size_t *avail);

/**
 * lws_buflist_linear_use(): copy and consume from buflist head
 *
 * \param head: list head
 * \param buf: buffer to copy linearly into
 * \param len: length of buffer available
 *
 * Copies a possibly fragmented buflist from the head into the linear output
 * buffer \p buf for up to length \p len, and consumes the buflist content that
 * was copied out.
 *
 * Since it was consumed, calling again will resume copying out and consuming
 * from as far as it got the first time.
 *
 * Returns the number of bytes written into \p buf.
 */
LWS_VISIBLE LWS_EXTERN int
lws_buflist_linear_use(struct lws_buflist **head, uint8_t *buf, size_t len);

/**
 * lws_buflist_fragment_use(): copy and consume <= 1 frag from buflist head
 *
 * \param head: list head
 * \param buf: NULL, buffer to copy linearly into
 * \param len: length of buffer available
 * \param frag_first: pointer to char written on exit to if this is start of frag
 * \param frag_fin: pointer to char written on exit to if this is end of frag
 *
 * Copies all or part of the fragment at the start of a buflist from the head
 * into the output buffer \p buf for up to length \p len, and consumes the
 * buflist content that was copied out.
 *
 * Since it was consumed, calling again will resume copying out and consuming
 * from as far as it got the first time.
 *
 * It's legal for buf to be NULL and / or len = 0.  In this case nothing is
 * "used" and the effect is to set `frag_first` according to if we are at the
 * start of the fragment and 0 is returned.
 *
 * Returns the number of bytes written into \p buf.
 */
LWS_VISIBLE LWS_EXTERN int
lws_buflist_fragment_use(struct lws_buflist **head, uint8_t *buf,
			 size_t len, char *frag_first, char *frag_fin);

/**
 * lws_buflist_destroy_all_segments(): free all segments on the list
 *
 * \param head: list head
 *
 * This frees everything on the list unconditionally.  *head is always
 * NULL after this.
 */
LWS_VISIBLE LWS_EXTERN void
lws_buflist_destroy_all_segments(struct lws_buflist **head);

/**
 * lws_buflist_describe(): debug helper logging buflist status
 *
 * \param head: list head
 * \param id: pointer shown in debug list
 * \param reason: reason string show in debug list
 *
 * Iterates through the buflist segments showing position and size.
 * This only exists when lws was built in debug mode
 */
LWS_VISIBLE LWS_EXTERN void
lws_buflist_describe(struct lws_buflist **head, void *id, const char *reason);

/**
 * lws_buflist_get_frag_start_or_NULL(): get pointer to start of fragment
 *
 * \param head: list head
 *
 * This gets you a pointer to the start of the fragment payload, no matter
 * how much of it you may have 'used' already.  This is useful for schemes
 * where you prepend something to the payload and need to reference it no
 * matter how much of it you have consumed or the fragmentation details.
 *
 * If the buflist is empty, it will return NULL.
 */
LWS_VISIBLE LWS_EXTERN void *
lws_buflist_get_frag_start_or_NULL(struct lws_buflist **head);


/* --- lws_buflist2 (doubly-linked) --- */

struct lws_buflist2_owner {
	struct lws_dll2_owner	owner;
	size_t			total_len;
	size_t			limit;
};

struct lws_buflist2;

/**
 * lws_buflist2_append_segment(): add buffer to buflist2 at tail
 *
 * \param owner: list owner
 * \param buf: buffer to stash
 * \param len: length of buffer to stash
 *
 * Returns -1 on OOM, 1 if this was the first segment on the list, and 0 if
 * it was a subsequent segment.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_buflist2_append_segment(struct lws_buflist2_owner *owner, const uint8_t *buf,
			    size_t len);

/**
 * lws_buflist2_append_segment_take_ownership(): add buffer to buflist2 at tail
 *
 * \param owner: list owner
 * \param buf: buffer to stash, must be allocated by lws_malloc
 * \param len: length of buffer to stash
 *
 * Returns -1 on OOM, 1 if this was the first segment on the list, and 0 if
 * it was a subsequent segment. The buflist takes ownership of \p buf and
 * will free it using lws_free() when it is exhausted.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_buflist2_append_segment_take_ownership(struct lws_buflist2_owner *owner, uint8_t *buf, size_t len);

/**
 * lws_buflist2_next_segment_len(): number of bytes left in current segment
 *
 * \param owner: list owner
 * \param buf: if non-NULL, *buf is written with the address of the start of
 *		the remaining data in the segment
 *
 * Returns the number of bytes left in the current segment.  0 indicates
 * that the buflist is empty (there are no segments on the buflist).
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_buflist2_next_segment_len(struct lws_buflist2_owner *owner, uint8_t **buf);

/**
 * lws_buflist2_use_segment(): remove len bytes from the current segment
 *
 * \param owner: list owner
 * \param len: number of bytes to mark as used
 *
 * If len is less than the remaining length of the current segment, the position
 * in the current segment is simply advanced and it returns.
 *
 * If len uses up the remaining length of the current segment, then the segment
 * is deleted and the list head moves to the next segment if any.
 *
 * Returns the number of bytes left in the current segment.  0 indicates
 * that the buflist is empty (there are no segments on the buflist).
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_buflist2_use_segment(struct lws_buflist2_owner *owner, size_t len);

/**
 * lws_buflist2_total_len(): Get the total size of the buflist
 *
 * \param owner: list owner
 *
 * Returns the total number of bytes held on all segments of the buflist
 */
static LWS_INLINE size_t
lws_buflist2_total_len(struct lws_buflist2_owner *owner) { return owner->total_len; }

/**
 * lws_buflist2_fragment_use(): copy and consume <= 1 frag from buflist head
 *
 * \param owner: list owner
 * \param buf: NULL, buffer to copy linearly into
 * \param len: length of buffer available
 * \param frag_first: pointer to char written on exit to if this is start of frag
 * \param frag_fin: pointer to char written on exit to if this is end of frag
 *
 * Copies all or part of the fragment at the start of a buflist from the head
 * into the output buffer \p buf for up to length \p len, and consumes the
 * buflist content that was copied out.
 *
 * Since it was consumed, calling again will resume copying out and consuming
 * from as far as it got the first time.
 *
 * It's legal for buf to be NULL and / or len = 0.  In this case nothing is
 * "used" and the effect is to set `frag_first` according to if we are at the
 * start of the fragment and 0 is returned.
 *
 * Returns the number of bytes written into \p buf.
 */
LWS_VISIBLE LWS_EXTERN int
lws_buflist2_fragment_use(struct lws_buflist2_owner *owner, uint8_t *buf,
			  size_t len, char *frag_first, char *frag_fin);

/**
 * lws_buflist2_destroy_all_segments(): free all segments on the list
 *
 * \param owner: list owner
 *
 * This frees everything on the list unconditionally.  The owner is reset.
 */
LWS_VISIBLE LWS_EXTERN void
lws_buflist2_destroy_all_segments(struct lws_buflist2_owner *owner);

/**
 * lws_buflist2_get_frag_start_or_NULL(): get pointer to start of fragment
 *
 * \param owner: list owner
 *
 * This gets you a pointer to the start of the fragment payload, no matter
 * how much of it you may have 'used' already.  This is useful for schemes
 * where you prepend something to the payload and need to reference it no
 * matter how much of it you have consumed or the fragmentation details.
 *
 * If the buflist is empty, it will return NULL.
 */
LWS_VISIBLE LWS_EXTERN void *
lws_buflist2_get_frag_start_or_NULL(struct lws_buflist2_owner *owner);



/**
 * lws_crc32(): calculate CRC32 of a buffer
 *
 * \param crc: seed CRC
 * \param buf: the data to handle
 * \param len: the length of the data to handle
 */
LWS_VISIBLE LWS_EXTERN uint32_t
lws_crc32(uint32_t crc, const void *buf, size_t len);



struct lws_wsmsg_info;

typedef void (*lws_wsmsg_transfer_cb)(struct lws_wsmsg_info *info);

typedef struct lws_wsmsg_info {
	struct lws_buflist2_owner *upstream;		/* the upstream buflist */
	struct lws_buflist2_owner *private_owners;	/* array of private reassembly buflists */
	int			private_source_idx;	/* which index to use in private_owners */
	lws_wsmsg_transfer_cb	optional_cb;		/* optional transfer callback */
	void			*opaque;		/* optional opaque pointer */
	const uint8_t		*buf;			/* array to add */
	size_t			len;			/* length of bytes in array */
	unsigned int		ss_flags;		/* SS flags for SOM / EOM */
} lws_wsmsg_info_t;

/**
 * lws_wsmsg_append() - append to buflist via private buflists
 *
 * \param info: the info struct, filled in before calling
 *
 * This api allows you to pass incoming fragments through a private buflist
 * until the message it contains is reassembled and complete.  At that point, if
 * the upstream buflist is not blocked by being in the middle of a message itself,
 * the fragments are added to the end of an upstream buflist and the private
 * buflist left empty.
 *
 * As an optimization, if the upstream buflist is not blocked waiting for an EOM,
 * the private buflist is empty, and the incoming data represents a complete
 * message, then the incoming message is added directly to the upstream buflist.
 *
 * This method allows potentially many async connections with fragmented messages
 * to contribute to a single buflist containing only complete messages.  It's
 * not possible to add a partial message (without the EOM flag) to the upstream
 * buflist; when all parts of it have arrived it will be added.
 *
 * An array of private buflists is supported so that messages from many different
 * connections can be reassembled before moving to the upstream buflist.
 *
 * Optionally, instead of transfer to another buflist when the message is complete,
 * if the optional_cb is provided, this is called instead with the info struct, so
 * arbitrary operations can be performed by the user.
 *
 * The info->opaque pointer is not used by lws, it's there to facilitate passing
 * related user parameters in the callback case.
 *
 * The buflists are lws_buflist2s, so the upstream's length is available in O(1)
 * from lws_buflist2_total_len(), and appending costs the same however much is
 * already queued on it.  The upstream's own limit, if set, bounds what may be
 * appended to it directly; a reassembled message is moved on to it whole, its
 * bytes having been bounded by the private buflist's limit as they arrived.
 */
LWS_VISIBLE LWS_EXTERN int
lws_wsmsg_append(lws_wsmsg_info_t *info);

/*
 * lws_wsmsg_destroy() - free all allocations in private buflists
 *
 * \param private_owners: the array of private buflists
 * \param count_private_owners: the number of private buflists
 */
LWS_VISIBLE LWS_EXTERN void
lws_wsmsg_destroy(struct lws_buflist2_owner *private_owners,
		  size_t count_private_owners);



/*
 * Optional helpers for closely-managed stream flow control.  These are useful
 * when there is no memory for large rx buffers and instead tx credit is being
 * used to regulate the server sending data.
 *
 * When combined with stateful consumption-on-demand, this can be very effective
 * at managing data flows through restricted circumstances.  These helpers
 * implement a golden implementation that can be bound to a stream in its priv
 * data.
 *
 * The helper is sophisticated enough to contain a buflist to manage overflows
 * on heap and preferentially drain it.  RX goes through heap to guarantee the
 * consumer can exit cleanly at any time.
 */

enum {
	LWSDLOFLOW_STATE_READ, /* default, we want input */
	LWSDLOFLOW_STATE_READ_COMPLETED, /* we do not need further rx, every-
					  * thing is locally buffered or used */
	LWSDLOFLOW_STATE_READ_FAILED, /* operation has fatal error */
};

struct lws_ss_handle;

typedef struct lws_flow {
	lws_dll2_t			list;

	struct lws_ss_handle		*h;
	struct lws_buflist		*bl;

	const uint8_t			*data;
	size_t				len;		/* bytes left in data */
	uint32_t			blseglen;	/* bytes issued */
	int32_t				window;

	uint8_t				state;
} lws_flow_t;

/**
 * lws_flow_feed() - consume waiting data if ready for it
 *
 * \param flow: pointer to the flow struct managing waiting data
 *
 * This will bring out waiting data from the flow buflist when it is needed.
 */
LWS_VISIBLE LWS_EXTERN lws_stateful_ret_t
lws_flow_feed(lws_flow_t *flow);

/**
 * lws_flow_req() - request remote data if we have run low
 *
 * \param flow: pointer to the flow struct managing waiting data
 *
 * When the estimated remote tx credit is below flow->window, accounting for
 * what is in the buflist, add to the peer tx credit so it can send us more.
 */
LWS_VISIBLE LWS_EXTERN lws_stateful_ret_t
lws_flow_req(lws_flow_t *flow);

/**
 * lws_ptr_diff(): helper to report distance between pointers as an int
 *
 * \param head: the pointer with the larger address
 * \param tail: the pointer with the smaller address
 *
 * This helper gives you an int representing the number of bytes further
 * forward the first pointer is compared to the second pointer.
 */
#define lws_ptr_diff(head, tail) \
			((int)((char *)(head) - (char *)(tail)))

/**
 * lws_ptr_diff_size_t(): distance between pointers as a size_t
 *
 * \param head: the pointer with the larger address
 * \param tail: the pointer with the smaller address
 *
 * As lws_ptr_diff(), but the result is a size_t suitable for passing directly
 * as a buffer size.
 *
 * \p head MUST be >= \p tail: if it is not, the result is close to SIZE_MAX
 * and any bounded API you hand it to (lws_snprintf(), lws_strncpy(),
 * lws_strnncpy(), the base64 encoders) becomes unbounded.
 *
 * When \p head is an "end" pointer and \p tail is a cursor that a previous
 * lws_snprintf() may have advanced (it returns size on truncation, so the
 * cursor can land exactly on end), check tail >= head before using this.
 */
#define lws_ptr_diff_size_t(head, tail) \
			((size_t)(ssize_t)((char *)(head) - (char *)(tail)))

/**
 * lws_snprintf(): snprintf that truncates the returned length too
 *
 * \param str: destination buffer
 * \param size: bytes left in destination buffer
 * \param format: format string
 * \param ...: args for format
 *
 * This lets you correctly truncate buffers by concatenating lengths.  On
 * truncation the return is exactly \p size (never more), so the idiom
 * p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ...) can leave p sitting
 * exactly on end: check for that before writing another byte yourself, and
 * never use the return as an index into a buffer of \p size bytes.
 *
 * Returns 0 without writing anything if \p str is NULL or \p size is 0.  The
 * output is always NUL-terminated when size is nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_snprintf(char *str, size_t size, const char *format, ...) LWS_FORMAT(3);

/**
 * lws_strncpy(): strncpy that guarantees NUL on truncated copy
 *
 * \param dest: destination buffer
 * \param src: source buffer
 * \param size: total bytes available in the destination buffer
 *
 * Copies at most size - 1 bytes and always writes a terminating NUL at
 * dest[size - 1], so the result is NUL-terminated even when truncated.
 *
 * As a special case, size == 0 writes nothing at all and returns dest
 * unmodified, since there is nowhere to put the NUL.  So a caller that derived
 * size from a remaining-space calculation must check for 0 itself before
 * treating dest as a string.
 *
 * Returns dest.
 */
LWS_VISIBLE LWS_EXTERN char *
lws_strncpy(char *dest, const char *src, size_t size);

/**
 * lws_strnncpy_size(): destination size lws_strnncpy() should use
 *
 * \param size1: length of the source string, which need not be NUL-terminated
 * \param destsize: total bytes available in the destination buffer
 *
 * Returns the smaller of \p size1 + 1 and \p destsize, computed in size_t and
 * without wrapping when \p size1 is SIZE_MAX.  Exists so lws_strnncpy()
 * evaluates each of its length arguments exactly once.
 */
static LWS_INLINE size_t
lws_strnncpy_size(size_t size1, size_t destsize)
{
	if (size1 == (size_t)-1)
		/* size1 + 1 would wrap to 0, leaving dest unterminated */
		return destsize;

	return size1 + 1u < destsize ? size1 + 1u : destsize;
}

/*
 * Variation where we want to use the smaller of two lengths, useful when the
 * source string is not NUL terminated.  \p size1 is the source length, ie, one
 * less than the destination size it implies.
 */
#define lws_strnncpy(dest, src, size1, destsize) \
	lws_strncpy(dest, src, lws_strnncpy_size((size_t)(size1), \
						 (size_t)(destsize)))

/**
 * lws_check_utf8(): validate a chunk of a UTF-8 byte stream
 *
 * \param state: decode state, start it at 0 and keep it between chunks
 * \param buf: the chunk of bytes to check
 * \param len: the number of bytes in \p buf
 *
 * Checks \p buf is valid UTF-8 (RFC 3629: no overlong forms, surrogates or
 * code points past U+10FFFF), carrying a sequence split across chunks in
 * \p state.  Returns 0 if everything seen so far is valid, or nonzero at the
 * first invalid byte.
 *
 * A complete string is valid only if this returns 0 *and* \p state is 0
 * afterwards: a nonzero state means it ended partway through a sequence.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_check_utf8(unsigned char *state, const unsigned char *buf, size_t len);

/**
 * lws_utf8_trim_partial(): drop an incomplete UTF-8 sequence from the end
 *
 * \param s: the string, which may be shortened in place
 * \param len: the length of \p s
 *
 * Bounded copies and formatters like lws_strncpy() and lws_snprintf()
 * truncate on a byte boundary, which can leave just the start of a multibyte
 * UTF-8 sequence at the end of a valid UTF-8 string.  That is invalid UTF-8,
 * and, eg, a browser fails a websocket TEXT frame containing it.  If \p s
 * ends with an incomplete sequence, this removes it and NUL-terminates \p s
 * at the new length.  It does not otherwise validate \p s.
 *
 * Returns the new length of \p s, which is \p len if nothing was removed.
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_utf8_trim_partial(char *s, size_t len);

/**
 * lws_nstrstr(): like strstr for length-based strings without terminating NUL
 *
 * \param buf: the string to search
 * \param len: the length of the string to search
 * \param name: the substring to search for
 * \param nl: the length of name
 *
 * Returns NULL if \p name is not present in \p buf.  Otherwise returns the
 * address of the first instance of \p name in \p buf.
 *
 * Neither buf nor name need to be NUL-terminated.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_nstrstr(const char *buf, size_t len, const char *name, size_t nl);

/**
 * lws_json_simple_find(): dumb JSON string parser
 *
 * \param buf: the JSON to search
 * \param len: the length of the JSON to search
 * \param name: the name field to search the JSON for, eg, "\"myname\":"
 * \param alen: set to the length of the argument part if non-NULL return
 *
 * Either returns NULL if \p name is not present in buf, or returns a pointer
 * to the argument body of the first instance of \p name, and sets *alen to the
 * length of the argument body.
 *
 * This can cheaply handle fishing out, eg, myarg from {"myname": "myarg"} by
 * searching for "\"myname\":".  It will return a pointer to myarg and set *alen
 * to 5.  It equally handles args like "myname": true, or "myname":false, and
 * null or numbers are all returned as delimited strings.
 *
 * Anything more complicated like the value is a subobject or array, you should
 * parse it using a full parser like lejp.  This is suitable is the JSON is
 * and will remain short and simple, and contains well-known names amongst other
 * extensible JSON members.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_json_simple_find(const char *buf, size_t len, const char *name, size_t *alen);

/**
 * lws_json_simple_strcmp(): dumb JSON string comparison
 *
 * \param buf: the JSON to search
 * \param len: the length of the JSON to search
 * \param name: the name field to search the JSON for, eg, "\"myname\":"
 * \param comp: return a strcmp of this and the discovered argument
 *
 * Helper that combines lws_json_simple_find() with strcmp() if it was found.
 * If the \p name was not found, returns -1.  Otherwise returns a strcmp()
 * between what was found and \p comp, ie, return 0 if they match or something
 * else if they don't.
 *
 * If the JSON is relatively simple and you want to target constrained
 * devices, this can be a good choice.  If the JSON may be complex, you
 * should use a full JSON parser.
 */
LWS_VISIBLE LWS_EXTERN int
lws_json_simple_strcmp(const char *buf, size_t len, const char *name, const char *comp);

/**
 * lws_hex_len_to_byte_array(): convert hex string like 0123456789ab into byte data
 *
 * \param h: incoming hex string
 * \param hlen: number of chars to process at \p h
 * \param dest: array to fill with binary decodes of hex pairs from h
 * \param max: maximum number of bytes dest can hold, must be at least half
 *		the size of strlen(h)
 *
 * This converts hex strings into an array of 8-bit representations, ie the
 * input "abcd" produces two bytes of value 0xab and 0xcd.
 *
 * Returns number of bytes produced into \p dest, or -1 on error.
 *
 * Errors include non-hex chars and an odd count of hex chars in the input
 * string.
 */
LWS_VISIBLE LWS_EXTERN int
lws_hex_len_to_byte_array(const char *h, size_t hlen, uint8_t *dest, int max);

/**
 * lws_hex_to_byte_array(): convert hex string like 0123456789ab into byte data
 *
 * \param h: incoming NUL-terminated hex string
 * \param dest: array to fill with binary decodes of hex pairs from h
 * \param max: maximum number of bytes dest can hold, must be at least half
 *		the size of strlen(h)
 *
 * This converts hex strings into an array of 8-bit representations, ie the
 * input "abcd" produces two bytes of value 0xab and 0xcd.
 *
 * Returns number of bytes produced into \p dest, or -1 on error.
 *
 * Errors include non-hex chars and an odd count of hex chars in the input
 * string.
 */
LWS_VISIBLE LWS_EXTERN int
lws_hex_to_byte_array(const char *h, uint8_t *dest, int max);

/**
 * lws_hex_from_byte_array(): render byte array as hex char string
 *
 * \param src: incoming binary source array
 * \param slen: length of src in bytes
 * \param dest: array to fill with hex chars representing src
 * \param len: max extent of dest, in bytes; must be at least 1
 *
 * This converts binary data of length slen at src, into a hex string at dest
 * of maximum length len, including the terminating NUL.  Even if truncated,
 * the result will be NUL-terminated.  If len is 0 nothing is written at all,
 * so dest is left as it was and is not NUL-terminated.
 */
LWS_VISIBLE LWS_EXTERN void
lws_hex_from_byte_array(const uint8_t *src, size_t slen, char *dest, size_t len);

/**
 * lws_hex_random(): generate len - 1 characters of random ascii hex
 *
 * \param context: the lws_context used to get the random
 * \param dest: destination for hex ascii chars
 * \param len: the number of bytes the buffer dest points to can hold; must
 *	       be at least 1
 *
 * This writes exactly len - 1 random ascii-hex characters followed by a
 * terminating NUL, ie, it always fills the buffer.  Returns 0 on success, or
 * nonzero if len was 0 or the platform random was unavailable, in which case
 * dest is not modified.
 *
 * There will not be any characters produced that are not 0-9, a-f, so it's
 * safe to go straight into, eg, JSON.
 */
LWS_VISIBLE LWS_EXTERN int
lws_hex_random(struct lws_context *context, char *dest, size_t len);

/*
 * lws_timingsafe_bcmp(): constant time memcmp
 *
 * \param a: first buffer
 * \param b: second buffer
 * \param len: count of bytes to compare
 *
 * Return 0 if the two buffers are the same, else nonzero.
 *
 * Always compares all of the buffer before returning, so it can't be used as
 * a timing oracle.
 */

LWS_VISIBLE LWS_EXTERN int
lws_timingsafe_bcmp(const void *a, const void *b, uint32_t len);

/**
 * lws_get_random(): fill a buffer with platform random data
 *
 * \param context: the lws context
 * \param buf: buffer to fill
 * \param len: how much to fill
 *
 * Fills buf with len bytes of random.  Returns the number of bytes set, if
 * not equal to len, then getting the random failed.
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_get_random(struct lws_context *context, void *buf, size_t len);
/**
 * lws_daemonize(): make current process run in the background
 *
 * \param _lock_path: the filepath to write the lock file
 *
 * Spawn lws as a background process, taking care of various things
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_daemonize(const char *_lock_path);
/**
 * lws_get_library_version(): return string describing the version of lws
 *
 * On unix, also includes the git describe
 */
LWS_VISIBLE LWS_EXTERN const char * LWS_WARN_UNUSED_RESULT
lws_get_library_version(void);

/**
 * lws_wsi_user() - get the user data associated with the connection
 * \param wsi: lws connection
 *
 * Not normally needed since it's passed into the callback
 */
LWS_VISIBLE LWS_EXTERN void *
lws_wsi_user(struct lws *wsi);

/**
 * lws_ensure_user_space() - allocate user space for wsi if not already allocated
 * \param wsi: lws connection
 *
 * returns 0 if user space exists or was allocated, else non-zero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_ensure_user_space(struct lws *wsi);

/**
 * lws_wsi_tsi() - get the service thread index the wsi is bound to
 * \param wsi: lws connection
 *
 * Only useful is LWS_MAX_SMP > 1
 */
LWS_VISIBLE LWS_EXTERN int
lws_wsi_tsi(struct lws *wsi);

/**
 * lws_set_wsi_user() - set the user data associated with the client connection
 * \param wsi: lws connection
 * \param user: user data
 *
 * By default lws allocates this and it's not legal to externally set it
 * yourself.  However client connections may have it set externally when the
 * connection is created... if so, this api can be used to modify it at
 * runtime additionally.
 */
LWS_VISIBLE LWS_EXTERN void
lws_set_wsi_user(struct lws *wsi, void *user);

/**
 * lws_parse_uri:	cut up prot:/ads:port/path into pieces
 *			Notice it does so by dropping '\0' into input string
 *			and the leading / on the path is consequently lost
 *
 * \param p:			incoming uri string.. will get written to
 * \param prot:		result pointer for protocol part (https://)
 * \param ads:		result pointer for address part
 * \param port:		result pointer for port part
 * \param path:		result pointer for path part
 *
 * You may also refer to unix socket addresses, using a '+' at the start of
 * the address.  In this case, the address should end with ':', which is
 * treated as the separator between the address and path (the normal separator
 * '/' is a valid part of the socket path).  Eg,
 *
 * http://+/var/run/mysocket:/my/path
 *
 * If the first character after the + is '@', it's interpreted by lws client
 * processing as meaning to use linux abstract namespace sockets, the @ is
 * replaced with a '\0' before use.
 *
 * \deprecated Use lws_parse_uri_create() instead.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_parse_uri(char *p, const char **prot, const char **ads, int *port,
	      const char **path) LWS_WARN_DEPRECATED;

typedef struct lws_parse_uri {
	const char	*scheme;
	const char	*host;
	const char	*path;
	uint16_t	port;
	char		unix_skt;
} lws_parse_uri_t;

/**
 * lws_parse_uri_create() - non-destructively parse a URI
 *
 * \param uri: the URI string to parse
 *
 * Returns a dynamically allocated struct containing the parsed scheme, host,
 * path, and port. The strings (scheme, host, path) point to memory allocated
 * sequentially right after the struct.
 *
 * Note: many lws apis like the client create api expect the strings to stick
 * around indefinitely. For that reason you might want to destroy() the results
 * of the parse after any users of the results that might be pointing to it
 * have been destroyed.
 *
 * Returns NULL on parsing failure or OOM.
 */
LWS_VISIBLE LWS_EXTERN lws_parse_uri_t * LWS_WARN_UNUSED_RESULT
lws_parse_uri_create(const char *uri);

/**
 * lws_parse_uri_destroy() - free a parsed URI struct
 *
 * \param pcuri: pointer to a pointer to the lws_parse_uri_t to free
 *
 * Frees the allocation made by lws_parse_uri_create() and sets the
 * pointer to NULL.
 */
LWS_VISIBLE LWS_EXTERN void
lws_parse_uri_destroy(lws_parse_uri_t **pcuri);

struct lws_switches {
	const char *sw;
	const char *doc;
};

LWS_VISIBLE LWS_EXTERN void
lws_switches_print_help(const char *prog, const struct lws_switches *switches, size_t count);


/**
 * lws_cmdline_option():	simple commandline parser
 *
 * \param argc:		count of argument strings
 * \param argv:		argument strings
 * \param val:		string to find
 *
 * Returns NULL if the string \p val is not found in the arguments.
 *
 * This only returns the first hit for \p val.
 *
 * If it is found, then it returns a pointer to the next character after \p val.
 * So if \p val is "-d", then for the commandlines "myapp -d15" and
 * "myapp -d 15", in both cases the return will point to the "15".
 *
 * In the case there is no argument, like "myapp -d", the return will
 * either point to the '\\0' at the end of -d, or to the start of the
 * next argument, ie, will be non-NULL.
 *
 * A single-letter switch like "-d" may have its value glued on, as in
 * "-d15".  Any longer switch only matches an argument that is exactly \p val,
 * or \p val followed by "=value" (or, if \p val itself ends in '=', by the
 * value), never an argument that merely begins with \p val: "--port" does not
 * match "--port-s", nor "--h2" match "--h2-port".
 *
 * This original api variant does not handle stdin-passed commandline content,
 * only that present in the passed argc / argv.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_cmdline_option(int argc, const char **argv, const char *val);

/**
 * lws_cmdline_options():	simple commandline parser
 *
 * \param argc:		count of argument strings
 * \param argv:		argument strings
 * \param val:		string to find
 * \param last:		last successful return from previous call
 *
 * Returns NULL if the string \p val is not found in the arguments.
 *
 * Before checking, the api aligns itself to the place of the \p last
 * hit (or the beginning of the commandline if NULL), and starts checking
 * from just beyond that.  In this way you can get the first, or
 * incrementally get multiple results, for every hit.
 *
 * If a match is found, then it returns a pointer to the next character after \p val.
 * So if \p val is "-d", then for the commandlines "myapp -d15" and
 * "myapp -d 15", in both cases the return will point to the "15".
 *
 * In the case there is no argument, like "myapp -d", the return will
 * either point to the '\\0' at the end of -d, or to the start of the
 * next argument, ie, will be non-NULL indicating success.
 *
 * A single-letter switch like "-d" may have its value glued on, as in
 * "-d15".  Any longer switch only matches an argument that is exactly \p val,
 * or \p val followed by "=value" (or, if \p val itself ends in '=', by the
 * value), never an argument that merely begins with \p val: "--port" does not
 * match "--port-s", nor "--h2" match "--h2-port".
 *
 * This original api variant does not handle stdin-passed commandline content,
 * only that present in the passed argc / argv.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_cmdline_options(int argc, const char * const *argv, const char *val, const char *last);

/**
 * lws_cmdline_options_cx():	simple commandline parser
 *
 * \param cx:		the lws_context
 * \param val:		string to find
 * \param last:		last successful return from previous call
 *
 * Returns NULL if the string \p val is not found in the arguments.
 *
 * Before checking, the api aligns itself to the place of the \p last
 * hit (or the beginning of the commandline if NULL), and starts checking
 * from just beyond that.  In this way you can get the first, or
 * incrementally get multiple results, for every hit.
 * 
 * If a match is found, then it returns a pointer to the next character after \p val.
 * So if \p val is "-d", then for the commandlines "myapp -d15" and
 * "myapp -d 15", in both cases the return will point to the "15".
 *
 * In the case there is no argument, like "myapp -d", the return will
 * either point to the '\\0' at the end of -d, or to the start of the
 * next argument, ie, will be non-NULL indicating success.
 *
 * A single-letter switch like "-d" may have its value glued on, as in
 * "-d15".  Any longer switch only matches an argument that is exactly \p val,
 * or \p val followed by "=value" (or, if \p val itself ends in '=', by the
 * value), never an argument that merely begins with \p val: "--port" does not
 * match "--port-s", nor "--h2" match "--h2-port".
 *
 * This api variant handles stdin-passed commandline content, placing it
 * after the argc / argv content.  You must ensure the context creation
 * info .argc and .argv were set to the application's main argc and argv,
 * either manually or it is handled for you as a side-effect of calling
 * lws_cmdline_option_handle_builtin().
 */

LWS_VISIBLE LWS_EXTERN const char *
lws_cmdline_options_cx(const struct lws_context *cx, const char *val, const char *last);

/**
 * lws_cmdline_option_cx():	simple commandline parser
 *
 * \param cx:		the lws_context
 * \param val:		string to find
 *
 * Returns NULL if the string \p val is not found in the arguments.
 *
 * This only returns the first hit for \p val.
 *
 * If a match is found, then it returns a pointer to the next character after \p val.
 * So if \p val is "-d", then for the commandlines "myapp -d15" and
 * "myapp -d 15", in both cases the return will point to the "15".
 *
 * In the case there is no argument, like "myapp -d", the return will
 * either point to the '\\0' at the end of -d, or to the start of the
 * next argument, ie, will be non-NULL indicating success.
 *
 * A single-letter switch like "-d" may have its value glued on, as in
 * "-d15".  Any longer switch only matches an argument that is exactly \p val,
 * or \p val followed by "=value" (or, if \p val itself ends in '=', by the
 * value), never an argument that merely begins with \p val: "--port" does not
 * match "--port-s", nor "--h2" match "--h2-port".
 *
 * This api variant handles stdin-passed commandline content, placing it
 * after the argc / argv content.  You must ensure the context creation
 * info .argc and .argv were set to the application's main argc and argv,
 * either manually or it is handled for you as a side-effect of calling
 * lws_cmdline_option_handle_builtin().
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_cmdline_option_cx(const struct lws_context *cx, const char *val);

/**
 * lws_cmdline_option_cx_argv0(): return argv[0] from the context creation
 *
 * \param cx:		the lws_context
 *
 * Returns the original process executable path (argv[0]) provided during
 * context creation, or NULL if unavailable.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_cmdline_option_cx_argv0(const struct lws_context *cx);

/**
 * lws_cmdline_option_handle_builtin(): apply standard cmdline options
 *
 * \param argc:		count of argument strings
 * \param argv:		argument strings
 * \param info:		context creation info
 *
 * Applies standard options to the context creation info to save them having
 * to be (unevenly) copied into the minimal examples.
 *
 * Applies default log levels that can be overriden by -d
 *
 * -h and --help print the builtin switches and exit(0), so an application
 * calling this must not give -h a meaning of its own.  Builtins match the same
 * way as lws_cmdline_option(), so an application switch that only begins with
 * a builtin's name, like --h2-port, does not trigger the builtin.
 *
 * --log-spew-tail <lines> sets how many lines of a log spew are retained and
 * replayed when it eases, see lws_log_spew_tail_lines()
 *
 * -4 forces IPv4-only and -6 IPv6-only operation, by disabling the other
 * address family at context level, so DNS results for it are filtered out
 * and no listeners are created for it.  If both are given, -6 wins.
 *
 * Also takes the event loop switches --uv, --event, --ev, --glib, --sd and
 * --uloop (the same ones the eventlib-foreign example takes), or the
 * LWS_EVLIB environment variable with the switch name without the dashes,
 * so any example, and so any ctest, can be run on a built-in event library.
 * LWS_EVLIB is applied at context creation only if the app did not choose an
 * event lib itself (an evlib option, info->event_lib_custom or
 * info->foreign_loops), and is ignored in set-uid / set-gid processes.
 *
 * Built with LWS_WITH_CRASH_BACKTRACE, it also calls
 * lws_crash_backtrace_install(), so an example or test that crashes prints
 * where.
 */
LWS_VISIBLE LWS_EXTERN void
lws_cmdline_option_handle_builtin(int argc, const char **argv,
				  struct lws_context_creation_info *info);

#if defined(LWS_WITH_CRASH_BACKTRACE)
/**
 * lws_crash_backtrace_install() - print a backtrace if the process crashes
 *
 * On SIGSEGV, SIGBUS, SIGILL, SIGFPE or SIGABRT, eg, a failed assert(), write
 * the call stack to stderr with backtrace_symbols_fd(), then die of the signal
 * as the process would have anyway, so whatever waits for it, and the
 * platform's core files or crash reports, see it the same.
 *
 * A signal the process already handles or ignores is left alone.  The
 * handler runs on an alternate signal stack, if the calling thread doesn't
 * have one already, so a stack overflow in that thread is reported too.
 * Other threads' crashes are reported on their own stack.
 *
 * On windows, a fault is a structured exception, so it is caught by an
 * unhandled exception filter, unless the application set one, and SIGABRT by
 * a CRT signal handler.  DbgHelp names the frames, with source lines where it
 * finds the .pdb.  The exception then goes on to Windows Error Reporting, and
 * abort() exits with code 3, as they would have.
 *
 * Returns 0 if installed, or nonzero if it couldn't be.
 */
LWS_VISIBLE LWS_EXTERN int
lws_crash_backtrace_install(void);
#endif

/**
 * lws_parse_iso8601() - strictly parse an ISO8601 / RFC3339-style date string
 *
 * \param ads: the date string to parse
 *
 * Returns the unixtime represented by the string, or 0 if parsing failed.
 *
 * Accepts YYYY-MM-DD alone, or followed by 'T', 't' or ' ' and a complete
 * HH:MM:SS time part.  Fields must be zero-padded to their full width and
 * within range; any fraction or timezone indicator trailing the seconds is
 * validated for shape but otherwise ignored, the time is always taken as
 * UTC.
 */
LWS_VISIBLE LWS_EXTERN lws_usec_t
lws_parse_iso8601(const char *ads);

/**
 * lws_now_secs(): return seconds since 1970-1-1
 */
LWS_VISIBLE LWS_EXTERN unsigned long
lws_now_secs(void);

/**
 * lws_now_usecs(): return useconds since 1970-1-1
 */
LWS_VISIBLE LWS_EXTERN lws_usec_t
lws_now_usecs(void);

/**
 * lws_get_context - Allow getting lws_context from a Websocket connection
 * instance
 *
 * With this function, users can access context in the callback function.
 * Otherwise users may have to declare context as a global variable.
 *
 * \param wsi:	Websocket connection instance
 */
LWS_VISIBLE LWS_EXTERN struct lws_context * LWS_WARN_UNUSED_RESULT
lws_get_context(const struct lws *wsi);

/**
 * lws_get_vhost_listen_port - Find out the port number a vhost is listening on
 *
 * In the case you passed 0 for the port number at context creation time, you
 * can discover the port number that was actually chosen for the vhost using
 * this api.
 *
 * \param vhost:	Vhost to get listen port from
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_get_vhost_listen_port(struct lws_vhost *vhost);

/**
 * lws_get_count_threads(): how many service threads the context uses
 *
 * \param context: the lws context
 *
 * By default this is always 1, if you asked for more than lws can handle it
 * will clip the number of threads.  So you can use this to find out how many
 * threads are actually in use.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_get_count_threads(struct lws_context *context);

/**
 * lws_get_parent() - get parent wsi or NULL
 * \param wsi: lws connection
 *
 * Specialized wsi like cgi stdin/out/err are associated to a parent wsi,
 * this allows you to get their parent.
 */
LWS_VISIBLE LWS_EXTERN struct lws * LWS_WARN_UNUSED_RESULT
lws_get_parent(const struct lws *wsi);

/**
 * lws_get_child() - get child wsi or NULL
 * \param wsi: lws connection
 *
 * Allows you to find a related wsi from the parent wsi.
 */
LWS_VISIBLE LWS_EXTERN struct lws * LWS_WARN_UNUSED_RESULT
lws_get_child(const struct lws *wsi);

/**
 * lws_get_effective_uid_gid() - find out eventual uid and gid while still root
 *
 * \param context: lws context
 * \param uid: pointer to uid result
 * \param gid: pointer to gid result
 *
 * This helper allows you to find out what the uid and gid for the process will
 * be set to after the privileges are dropped, beforehand.  So while still root,
 * eg in LWS_CALLBACK_PROTOCOL_INIT, you can arrange things like cache dir
 * and subdir creation / permissions down /var/cache dynamically.
 */
LWS_VISIBLE LWS_EXTERN void
lws_get_effective_uid_gid(struct lws_context *context, uid_t *uid, gid_t *gid);

/**
 * lws_plat_user_to_uid() - Find uid from username
 * \param username: string username, or string containing numeric uid
 * \param puid: pointer to uid_t to receive result
 *
 * Returns 0 if found and *puid is set, else nonzero.
 * If the string contains a number, it is parsed directly.
 */
LWS_VISIBLE LWS_EXTERN int
lws_plat_user_to_uid(const char *username, uid_t *puid);

/**
 * lws_plat_group_to_gid() - Find gid from groupname
 * \param groupname: string groupname, or string containing numeric gid
 * \param pgid: pointer to gid_t to receive result
 *
 * Returns 0 if found and *pgid is set, else nonzero.
 * If the string contains a number, it is parsed directly.
 */
LWS_VISIBLE LWS_EXTERN int
lws_plat_group_to_gid(const char *groupname, gid_t *pgid);

LWS_VISIBLE LWS_EXTERN void *
lws_get_opaque_parent_data(const struct lws *wsi);

LWS_VISIBLE LWS_EXTERN void
lws_set_opaque_parent_data(struct lws *wsi, void *data);

LWS_VISIBLE LWS_EXTERN void *
lws_get_opaque_user_data(const struct lws *wsi);

LWS_VISIBLE LWS_EXTERN void
lws_set_opaque_user_data(struct lws *wsi, void *data);

/**
 * lws_get_child_pending_on_writable() - deprecated, always 0
 *
 * \param wsi: ignored
 *
 * \deprecated A child whose io its parent carried marked the parent as
 * having a writeable pending for it; nothing has done that since the parent
 * stopped carrying children's io, so this always returns 0.
 */
LWS_VISIBLE LWS_EXTERN int
lws_get_child_pending_on_writable(const struct lws *wsi) LWS_WARN_DEPRECATED;

/**
 * lws_clear_child_pending_on_writable() - deprecated, does nothing
 *
 * \param wsi: ignored
 *
 * \deprecated See lws_get_child_pending_on_writable()
 */
LWS_VISIBLE LWS_EXTERN void
lws_clear_child_pending_on_writable(struct lws *wsi) LWS_WARN_DEPRECATED;

LWS_VISIBLE LWS_EXTERN int
lws_get_close_length(struct lws *wsi);

LWS_VISIBLE LWS_EXTERN unsigned char *
lws_get_close_payload(struct lws *wsi);

/**
 * lws_wsi_close_cause() - say why a connection is closing
 *
 * \param wsi: the connection, or a stream on one
 * \param buf: where to render the cause
 * \param len: size of buf
 *
 * When a connection goes down, the reason is usually only seen deep inside
 * lws: the peer closed or reset it, a read or a write on it failed, one of
 * its timeouts, or its validity check, expired.  lws keeps the first such
 * cause it sees on the wsi, so code dealing with the close, eg, in
 * LWS_CALLBACK_CLOSED, LWS_CALLBACK_CLIENT_CONNECTION_ERROR or
 * LWS_CALLBACK_WSI_DESTROY, can say why it happened.
 *
 * Renders, eg, "peer closed", "peer hung up", "rx failed, errno 104",
 * "tx failed, errno 32", "peer closed without tls close_notify",
 * "timed out, pending timeout 3", "no reply to validity ping", "peer sent ws
 * close, status 1001", or "closing with ws status 1002", when lws, or the
 * protocol with lws_close_reason(), closed it giving a ws status.  A stream
 * takes its connection's cause when the connection closes under it.  When
 * none of those caused it, it's the internal name of what closed it, eg,
 * "close_and_handled" when the protocol callback asked for the close, which
 * the code that asked will know more about.
 *
 * Returns the length of what was rendered, 0 with buf set to "" when the
 * wsi has not started closing.
 */
LWS_VISIBLE LWS_EXTERN int
lws_wsi_close_cause(struct lws *wsi, char *buf, size_t len);

/**
 * lws_get_network_wsi() - Returns wsi that has the tcp connection for this wsi
 *
 * \param wsi: wsi you have
 *
 * Returns wsi that has the tcp connection (which may be the incoming wsi)
 *
 * HTTP/1 connections will always return the incoming wsi
 * HTTP/2 connections may return a different wsi that has the tcp connection
 * HTTP/3 streams return the wsi that has the quic connection: on a server
 * that is the connection, never the udp listener it receives its packets by
 */
LWS_VISIBLE LWS_EXTERN
struct lws *lws_get_network_wsi(struct lws *wsi);

/**
 * lws_set_allocator() - custom allocator support
 *
 * \param realloc
 *
 * Allows you to replace the allocator (and deallocator) used by lws
 */
LWS_VISIBLE LWS_EXTERN void
lws_set_allocator(void *(*realloc)(void *ptr, size_t size, const char *reason));

/*
 * Reclaimable heap occupants
 *
 * Something that keeps bytes on the heap it could recreate from storage
 * later (a font's dictionary, an image's payload and decoder state) can
 * register as reclaimable.  When an allocation fails, the allocator asks the
 * least recently used unpinned occupants to evict what they hold, and then
 * retries: the code that wanted the memory, however deep in the stack, sees
 * only a successful allocation.  The occupant notices it is no longer
 * resident the next time it is touched and reloads then.
 *
 * evict() is called from inside the failed allocation, so it may only free
 * things, unlink list nodes and set flags: it must not allocate, and must
 * not destroy anything another part of the stack holds a pointer to.  An
 * occupant that is in use right now (a decoder mid-row, glyphs attached to
 * text being rendered) pins itself for the duration so it is skipped.
 */

typedef struct lws_reclaimable {
	lws_dll2_t		list;	/* LRU: oldest at the head */

	/**
	 * evict() - free what can be recreated later; returns bytes freed
	 */
	size_t			(*evict)(struct lws_reclaimable *r);

	size_t			resident; /* bytes evict() could free now */
	uint16_t		pins;	  /* nonzero: in use, not evictable */
} lws_reclaimable_t;

/**
 * lws_reclaimable_add() - register a heap occupant (as the most recently used)
 */
LWS_VISIBLE LWS_EXTERN void
lws_reclaimable_add(lws_reclaimable_t *r);

/**
 * lws_reclaimable_remove() - unregister; the occupant is being destroyed
 */
LWS_VISIBLE LWS_EXTERN void
lws_reclaimable_remove(lws_reclaimable_t *r);

/**
 * lws_reclaimable_touch() - the occupant was used: it is the most recently used now
 */
LWS_VISIBLE LWS_EXTERN void
lws_reclaimable_touch(lws_reclaimable_t *r);

/**
 * lws_reclaimable_pin() - the occupant is in use: not evictable until unpinned
 */
LWS_VISIBLE LWS_EXTERN void
lws_reclaimable_pin(lws_reclaimable_t *r);

LWS_VISIBLE LWS_EXTERN void
lws_reclaimable_unpin(lws_reclaimable_t *r);

/**
 * lws_reclaim() - ask unpinned occupants, least recently used first, to evict
 *
 * \param want: bytes to try to free
 *
 * Returns the bytes freed, which may be short of want.  The allocator calls
 * this itself when an allocation fails; it can also be called ahead of
 * something known to need a lot of heap at once.
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_reclaim(size_t want);

/**
 * lws_heap_limit_set() - simulate a small heap
 *
 * \param bytes: the most lws allocations may hold at once, 0 for no limit
 *
 * On platforms where lws accounts its allocations (glibc), an allocation
 * that would take the total past the limit fails as if the platform had run
 * out, triggering reclaim and, if that can't help, returning NULL.  For
 * driving the out-of-memory paths on a development box with the heap a
 * constrained target has.  No effect elsewhere.
 */
LWS_VISIBLE LWS_EXTERN void
lws_heap_limit_set(size_t bytes);

enum {
	/*
	 * Flags for enable and disable rxflow with reason bitmap and with
	 * backwards-compatible single bool.  b5..b0 are the user's, the
	 * reasons above them are the library's own.
	 */
	LWS_RXFLOW_REASON_USER_BOOL		= (1 << 0),
	LWS_RXFLOW_REASON_HTTP_RXBUFFER		= (1 << 6),
	LWS_RXFLOW_REASON_H2_PPS_PENDING	= (1 << 7),
	LWS_RXFLOW_REASON_MQTT_ACK_TX		= (1 << 8),
	/* b11..b9 are free for more library reasons */

	LWS_RXFLOW_REASON_APPLIES		= (1 << 14),
	LWS_RXFLOW_REASON_APPLIES_ENABLE_BIT	= (1 << 13),
	LWS_RXFLOW_REASON_APPLIES_ENABLE	= LWS_RXFLOW_REASON_APPLIES |
						  LWS_RXFLOW_REASON_APPLIES_ENABLE_BIT,
	LWS_RXFLOW_REASON_APPLIES_DISABLE	= LWS_RXFLOW_REASON_APPLIES,
	LWS_RXFLOW_REASON_FLAG_PROCESS_NOW	= (1 << 12),

};

/**
 * lws_rx_flow_control() - Enable and disable socket servicing for
 *				received packets.
 *
 * If the output side of a server process becomes choked, this allows flow
 * control for the input side.
 *
 * \param wsi:	Websocket connection instance to get callback for
 * \param enable:	0 = disable read servicing for this connection, 1 = enable
 *
 * If you need more than one additive reason for rxflow control, you can give
 * iLWS_RXFLOW_REASON_APPLIES_ENABLE or _DISABLE together with one or more of
 * b5..b0 set to idicate which bits to enable or disable.  If any bits are
 * enabled, rx on the connection is suppressed.
 *
 * LWS_RXFLOW_REASON_FLAG_PROCESS_NOW  flag may also be given to force any change
 * in rxflowbstatus to benapplied immediately, this should be used when you are
 * changing a wsi flow control state from outside a callback on that wsi.
 */
LWS_VISIBLE LWS_EXTERN int
lws_rx_flow_control(struct lws *wsi, int enable);

/**
 * lws_rx_flow_allow_all_protocol() - Allow all connections with this protocol to receive
 *
 * When the user server code realizes it can accept more input, it can
 * call this to have the RX flow restriction removed from all connections using
 * the given protocol.
 * \param context:	lws_context
 * \param protocol:	all connections using this protocol will be allowed to receive
 */
LWS_VISIBLE LWS_EXTERN void
lws_rx_flow_allow_all_protocol(const struct lws_context *context,
			       const struct lws_protocols *protocol);

/**
 * lws_remaining_packet_payload() - Bytes to come before "overall"
 *					      rx fragment is complete
 * \param wsi:		Websocket instance (available from user callback)
 *
 * This tracks how many bytes are left in the current ws fragment, according
 * to the ws length given in the fragment header.
 *
 * If the message was in a single fragment, and there is no compression, this
 * is the same as "how much data is left to read for this message".
 *
 * However, if the message is being sent in multiple fragments, this will
 * reflect the unread amount of the current **fragment**, not the message.  With
 * ws, it is legal to not know the length of the message before it completes.
 *
 * Additionally if the message is sent via the negotiated permessage-deflate
 * extension, zero is always reported.  You should use lws_is_final_fragment()
 * to find out if you have completed the message... in compressed case, it holds
 * back reporting the final fragment until it's also the final decompressed
 * block issued.
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_remaining_packet_payload(struct lws *wsi);

#if defined(LWS_WITH_DIR)

typedef enum {
	LDOT_UNKNOWN,
	LDOT_FILE,
	LDOT_DIR,
	LDOT_LINK,
	LDOT_FIFO,
	LDOTT_SOCKET,
	LDOT_CHAR,
	LDOT_BLOCK
} lws_dir_obj_type_t;

struct lws_dir_entry {
	const char *name;
	lws_dir_obj_type_t type;
};

typedef int
lws_dir_callback_function(const char *dirpath, void *user,
			  struct lws_dir_entry *lde);

struct lws_dir_info {
	const char 			*dirpath;
	void 				*user;
	lws_dir_callback_function	*cb;
	unsigned char			do_toplevel_cb:1;
};

/**
 * lws_dir() - get a callback for everything in a directory
 *
 * \param dirpath: the directory to scan
 * \param user: pointer to give to callback
 * \param cb: callback to receive information on each file or dir
 *
 * Calls \p cb (with \p user) for every object in dirpath.
 *
 * This form does not call the callback for the toplevel, dirpath dir
 * itself.  If you want to do that, use lws_dir_via_info(), with
 * .do_toplevel_cb nonzero.
 *
 * This wraps whether it's using POSIX apis, or libuv (as needed for windows,
 * since it refuses to support POSIX apis for this).
 *
 * Returns 1 if completed normally or 0 if the recursion ended early.  A
 * dirpath that can't be listed at all, eg, it doesn't exist or we may not
 * read it, also returns 1, like an empty one: see lws_dir_via_info() for how
 * to tell them apart.
 *
 * This is here for historical reasons, use the below lws_dir_via_info() for
 * new code, it's the same function but using an info struct type args.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dir(const char *dirpath, void *user, lws_dir_callback_function cb);

/**
 * lws_dir_via_info() - get a callback for everything in a directory
 *
 * \param info: details of what to scan and how
 *
 * All of the members of \p info should be set on entry.
 *
 * Calls \p info.cb (with \p info.user) for every object in info.dirpath.
 *
 * Set \p info.do_toplevel_cb to nonzero if you also want the callback to
 * be called for the toplevel dir, ie, dirpath itself.
 *
 * This wraps whether it's using POSIX apis, or libuv (as needed for windows,
 * since it refuses to support POSIX apis for this).
 *
 * Returns 1 if completed normally or 0 if the recursion ended early.  A
 * dirpath that can't be listed at all, eg, it doesn't exist or we may not
 * read it, also returns 1, like an empty one.  The toplevel callback only
 * comes if dirpath was listed, so a caller that must not take an unreadable
 * dir to be empty can set \p info.do_toplevel_cb and note that it came.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dir_via_info(struct lws_dir_info *info);


/**
 * lws_dir_rm_rf_cb() - callback for lws_dir that performs recursive rm -rf
 *
 * \param dirpath: directory we are at in lws_dir
 * \param user: ignored
 * \param lde: lws_dir info on the file or directory we are at
 *
 * This is a readymade rm -rf callback for use with lws_dir.  It recursively
 * removes everything below the starting dir; the caller rmdir()s the starting
 * dir itself afterwards if it wants it gone.  Symlinks are removed, never
 * followed, and a subtree nested more than 64 directories below the starting
 * dir is left in place (and logged) rather than recursed into without bound.
 *
 * Where the platform has openat() and friends (Linux, the BSDs, OSX, ...)
 * the walk is made relative to directory fds opened with O_NOFOLLOW, so a
 * directory swapped for a symlink while it is being removed is refused, not
 * followed out of the tree.  There the starting dir must itself be a real
 * directory, not a symlink to one, or nothing is removed.  On Windows
 * junctions and directory symlinks are removed without being walked into,
 * but the walk is by path, so one swapped in mid-walk can't be ruled out;
 * the same goes for platforms with neither.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dir_rm_rf_cb(const char *dirpath, void *user, struct lws_dir_entry *lde);

/**
 * lws_dir_symlink_rotate() - repoint a "current" symlink, keeping the old one
 *
 * \param cur: path of the symlink to repoint, containing \p cur_tag in its
 *		name, eg "/certs/crt/example.com-latest.crt"
 * \param target: what \p cur should point at now, exactly as it should be
 *		stored in the link (eg, a basename in the same directory)
 * \param cur_tag: the part of \p cur naming it as current, eg "-latest"
 * \param prev_tag: what replaces the last \p cur_tag in \p cur to name the
 *		link to the outgoing target, eg "-previous"
 *
 * If \p cur was already a symlink to something other than \p target, the
 * "previous" link (eg, "/certs/crt/example.com-previous.crt") is made to
 * point at what \p cur pointed at, replacing any older previous link.
 * Then \p cur is made to point at \p target.  Re-pointing \p cur at what it
 * already points at leaves the previous link alone.
 *
 * Each link is replaced atomically, via a temporary "<link>.tmp" renamed
 * over it, so something opening \p cur during the rotation sees either the
 * old or the new target, never a missing file.
 *
 * Returns 0 if \p cur now points at \p target.  Otherwise returns -1 with
 * errno saying why: EINVAL if \p cur doesn't contain \p cur_tag,
 * ENAMETOOLONG if a link path won't fit, or the errno of the symlink() or
 * rename() that failed.  Platforms without symlinks (Windows) return -1 with
 * ENOSYS, without touching anything.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dir_symlink_rotate(const char *cur, const char *target,
		       const char *cur_tag, const char *prev_tag);


/**
 * lws_dir_du_t: context for lws_dir_du_cb()
 *
 * It's zeroed before starting the lws_dir() walk.
 */

typedef struct lws_dir_du {
	uint64_t			size_in_bytes;
	uint32_t			count_files;
} lws_dir_du_t;

/**
 * lws_dir_du_cb() - callback for lws_dir that performs recursive du
 *
 * \param dirpath: directory we are at in lws_dir
 * \param user: pointer to a lws_dir_du_t to collate the results in
 * \param lde: lws_dir info on the file or directory we are at
 *
 * This is a readymade du -b callback for use with lws_dir.  It recursively
 * sums the sizes of all files it finds and the count of files.  The user
 an
 * lws_dir_du_t struct should be zeroed before starting the walk.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dir_du_cb(const char *dirpath, void *user, struct lws_dir_entry *lde);


/*
 * We pass every file in the base dir through a filter, and call back on the
 * ones that match.  Directories are ignored.
 *
 * The original path filter string may look like, eg, "sai-*.deb" or "*.txt"
 */

typedef int (*lws_dir_glob_cb_t)(void *data, const char *path);

typedef struct lws_dir_glob {
	const char		*filter;
	lws_dir_glob_cb_t	cb;
	void			*user;
} lws_dir_glob_t;

/**
 * lws_dir_glob_cb() - callback for lws_dir that performs filename globbing
 *
 * \param dirpath: directory we are at in lws_dir
 * \param user: pointer to your prepared lws_dir_glob_cb_t
 * \param lde: lws_dir info on the file or directory we are at
 *
 * \p user is prepared with an `lws_dir_glob_t` containing a callback for paths
 * that pass the filtering, a user pointer to pass to that callback, and a
 * glob string like "*.txt", "crash-*", "sai-*.deb" or a plain filename, with
 * at most one '*'.  It may not contain directories, the lws_dir must be started
 * at the correct dir.
 *
 * Only the base path passed to lws_dir is scanned, it does not look in subdirs.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dir_glob_cb(const char *dirpath, void *user, struct lws_dir_entry *lde);

#endif

/**
 * lws_get_allocated_heap() - if the platform supports it, returns amount of
 *				heap allocated by lws itself
 *
 * On glibc currently, this reports the total amount of current logical heap
 * allocation, found by tracking the amount allocated by lws_malloc() and
 * friends and accounting for freed allocations via lws_free().
 *
 * This is useful for confirming where processwide heap allocations actually
 * come from... this number represents all lws internal allocations, for
 * fd tables, wsi allocations, ah, etc combined.  It doesn't include allocations
 * from user code, since lws_malloc() etc are not exported from the library.
 *
 * On other platforms, it always returns 0.
 */
LWS_VISIBLE LWS_EXTERN size_t
lws_get_allocated_heap(void);

/**
 * lws_get_tsi() - Get thread service index wsi belong to
 * \param wsi:  websocket connection to check
 *
 * Returns more than zero (or zero if only one service thread as is the default).
 */
LWS_VISIBLE LWS_EXTERN int
lws_get_tsi(struct lws *wsi);

/**
 * lws_is_ssl() - Find out if connection is using SSL
 * \param wsi:	websocket connection to check
 *
 * Returns nonzero if the wsi is inside a tls tunnel, else zero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_is_ssl(struct lws *wsi);

#if defined(LWS_WITH_TLS)
/**
 * struct lws_tls_conn_info - what a tls connection negotiated
 *
 * The names are the ones the tls library uses, so the same thing can be
 * spelled differently on different backends (eg, the hybrid group is
 * "X25519MLKEM768" on OpenSSL and "X25519-MLKEM768" on GnuTLS).  A name the
 * backend can't tell us is left as "".
 */
typedef struct lws_tls_conn_info {
	char		version[16];	/**< eg, "TLSv1.3" */
	char		cipher[64];	/**< eg, "TLS_AES_256_GCM_SHA384" */
	char		group[40];	/**< key exchange group, eg, "X25519MLKEM768" */
	uint8_t		pq;		/**< 1 if group is post-quantum, eg ML-KEM */
} lws_tls_conn_info_t;

/**
 * lws_tls_conn_info() - Find out what a tls connection negotiated
 * \param wsi:	connection to check, a stream of an h2 or h3 connection is ok
 * \param ci:	struct to take the information
 *
 * Fills \p ci with the protocol version, cipher suite and key exchange
 * group the connection's tls handshake settled on, and sets ci->pq if the
 * group is a post-quantum one, eg, the RFC 10024 hybrid ML-KEM groups.
 *
 * Returns 0 if \p ci was filled, or nonzero if the connection has no tls
 * (yet) or the tls backend can't describe it.  lws also logs this at INFO
 * level as each tls handshake completes.
 */
LWS_VISIBLE LWS_EXTERN int
lws_tls_conn_info(struct lws *wsi, lws_tls_conn_info_t *ci);
#endif
/**
 * lws_is_cgi() - find out if this wsi is running a cgi process
 *
 * \param wsi: lws connection
 */
LWS_VISIBLE LWS_EXTERN int
lws_is_cgi(struct lws *wsi);

/**
 * lws_tls_jit_trust_blob_queury_skid() - walk jit trust blob for skid
 *
 * \param _blob: the start of the blob in memory
 * \param blen: the length of the blob in memory
 * \param skid: the SKID we are looking for
 * \param skid_len: the length of the SKID we are looking for
 * \param prpder: result pointer to receive a pointer to the matching DER
 * \param prder_len: result pointer to receive matching DER length
 *
 * Helper to scan a JIT Trust blob in memory for a trusted CA cert matching
 * a given SKID.  Returns 0 if found and *prpder and *prder_len are set, else
 * nonzero and neither is written: check the return, not *prpder.
 */
LWS_VISIBLE LWS_EXTERN int
lws_tls_jit_trust_blob_queury_skid(const void *_blob, size_t blen,
				   const uint8_t *skid, size_t skid_len,
				   const uint8_t **prpder, size_t *prder_len);

/**
 * lws_open() - platform-specific wrapper for open that prepares the fd
 *
 * \param __file: the filepath to open
 * \param __oflag: option flags
 *
 * This is a wrapper around platform open() that sets options on the fd
 * according to lws policy.  Currently that is FD_CLOEXEC to stop the opened
 * fd being available to any child process forked by user code.
 */
LWS_VISIBLE LWS_EXTERN int
lws_open(const char *__file, int __oflag, ...);

struct lws_wifi_scan { /* generic wlan scan item */
	struct lws_wifi_scan *next;
	char ssid[32];
	int32_t rssi; /* divide by .count to get db */
	uint8_t bssid[6];
	uint8_t count;
	uint8_t channel;
	uint8_t authmode;
};

LWS_VISIBLE LWS_EXTERN void
lws_explicit_bzero(void *p, size_t len);

typedef struct lws_humanize_unit {
	const char *name; /* array ends with NULL name */
	uint64_t factor;
} lws_humanize_unit_t;

LWS_VISIBLE LWS_EXTERN_FOR_DATA const lws_humanize_unit_t humanize_schema_si[7];
LWS_VISIBLE LWS_EXTERN_FOR_DATA const lws_humanize_unit_t humanize_schema_si_bytes[7];
LWS_VISIBLE LWS_EXTERN_FOR_DATA const lws_humanize_unit_t humanize_schema_us[8];

#if defined(_DEBUG)
LWS_VISIBLE LWS_EXTERN void
lws_assert_fourcc(uint32_t fourcc, uint32_t expected);
#else
#define lws_assert_fourcc(_a, _b) do { } while (0);
#endif

/**
 * lws_humanize() - Convert possibly large number to human-readable uints
 *
 * \param buf: result string buffer
 * \param len: remaining length in \p buf
 * \param value: the uint64_t value to represent
 * \param schema: and array of scaling factors and units
 *
 * This produces a concise string representation of \p value, referencing the
 * schema \p schema of scaling factors and units to find the smallest way to
 * render it.
 *
 * Three schema are exported from lws for general use, humanize_schema_si, which
 * represents as, eg, "  22.130Gi" or " 128      "; humanize_schema_si_bytes
 * which is the same but shows, eg, "  22.130GiB", and humanize_schema_us,
 * which represents a count of us as a human-readable time like "  14.350min",
 * or "  1.500d".
 *
 * You can produce your own schema tables.
 *
 * lws_humanize_pad() is the same but pads the lhs so that it
 * always produces the same length.
 */

LWS_VISIBLE LWS_EXTERN int
lws_humanize(char *buf, size_t len, uint64_t value,
	     const lws_humanize_unit_t *schema);

LWS_VISIBLE LWS_EXTERN int
lws_humanize_pad(char *p, size_t len, uint64_t v,
		 const lws_humanize_unit_t *schema);

LWS_VISIBLE LWS_EXTERN void
lws_ser_wu16be(uint8_t *b, uint16_t u);

LWS_VISIBLE LWS_EXTERN void
lws_ser_wu32be(uint8_t *b, uint32_t u32);

LWS_VISIBLE LWS_EXTERN void
lws_ser_wu64be(uint8_t *b, uint64_t u64);

LWS_VISIBLE LWS_EXTERN uint16_t
lws_ser_ru16be(const uint8_t *b);

LWS_VISIBLE LWS_EXTERN uint32_t
lws_ser_ru32be(const uint8_t *b);

LWS_VISIBLE LWS_EXTERN uint64_t
lws_ser_ru64be(const uint8_t *b);

LWS_VISIBLE LWS_EXTERN int
lws_vbi_encode(uint64_t value, void *buf);

LWS_VISIBLE LWS_EXTERN int
lws_vbi_decode(const void *buf, uint64_t *value, size_t len);

///@}

#if defined(LWS_WITH_SPAWN)

/* opaque internal struct */
struct lws_spawn_piped;

#if defined(WIN32)
struct _lws_siginfo_t {
	int retcode;
};
typedef struct _lws_siginfo_t siginfo_t;
#endif

/**
 * lws_spawn_resource_us_t - resource usage results from spawned process
 *
 * All time values are in uS.
 * All size values are in bytes, on every platform.
 *
 * They're for the spawned process and everything it started, eg, the
 * compilers under a build tool, not just the process itself.
 *
 * The cpu times are exact: what the kernel accounted to the process and the
 * children it waited for, to its cgroup on Linux when it was given one, or to
 * its job on Windows.
 *
 * peak_mem_rss is the most the tree had resident at once.  On Windows that's
 * the job's peak committed memory.  Elsewhere, while the process runs, lws
 * adds up the resident memory of it and its descendants (or of its cgroup's
 * members on Linux) every 200ms, if lws_spawn_piped_info
 * .res was given, and keeps the peak.  It errs high, since memory shared
 * between processes is counted in each, and is never less than the peak of
 * the biggest single process.
 *
 * oom_kills is how many of the tree's processes the OOM killer took while it
 * ran, on Linux when the spawn was given a cgroup, from the cgroup's
 * memory.events; 0 elsewhere or when it can't be read.  A build tool that
 * lost a compiler to it exits nonzero as for any other failure, so this is
 * how to tell the machine running out from the build being broken.
 */
typedef struct lws_spawn_resource_us {
	uint64_t			us_cpu_user;  /**< user space cpu time */
	uint64_t			us_cpu_sys;   /**< kernel space cpu time */

	uint64_t			peak_mem_rss; /**< peak resident memory */
	uint64_t			peak_mem_virt; /**< peak virtual memory */
	uint64_t			oom_kills;    /**< processes the OOM killer took */
} lws_spawn_resource_us_t;

typedef void (*lsp_cb_t)(void *opaque, const lws_spawn_resource_us_t *res,
			 siginfo_t *si, int we_killed_him);


/**
 * lws_spawn_piped_info - details given to create a spawned pipe
 *
 * \p owner: lws_dll2_owner_t that lists all active spawns, or NULL
 * \p vh: vhost to bind stdwsi to... from opt_parent if given
 * \p opt_parent: optional parent wsi for stdwsi
 * \p exec_array: argv for process to spawn
 * \p env_array: environment for spawned process, NULL ends env list
 * \p protocol_name: NULL, or vhost protocol name to bind stdwsi to
 * \p chroot_path: NULL, or chroot patch for child process
 * \p wd: working directory to cd to after fork, NULL defaults to /tmp
 * \p plsp: NULL, or pointer to the outer lsp pointer so it can be set NULL when destroyed
 * \p opaque: pointer passed to the reap callback, if any
 * \p reap_cb: callback when child process has been reaped and the lsp destroyed
 * \p tsi: tsi to bind stdwsi to... from opt_parent if given
 * \p cgroup_name_suffix: for Linux, encapsulate spawn into this new cgroup
 * \p p_cgroup_ret: NULL, or pointer to int to show if cgroups applied OK (0 = OK)
 * \p res: NULL, or pointer to a lws_spawn_resource_us_t to take the results,
 *	which also has lws keep track of the memory of the whole process tree
 *	while it runs, see lws_spawn_resource_us_t
 */
struct lws_spawn_piped_info {
	struct lws_dll2_owner		*owner;
	struct lws_vhost		*vh;
	struct lws			*opt_parent;

	const char * const		*exec_array;
	const char			**env_array;
	const char			*protocol_name;
	const char			*chroot_path;
	const char			*wd;

	struct lws_spawn_piped		**plsp;

	void				*opaque;

	lsp_cb_t			reap_cb;

	lws_spawn_resource_us_t		*res;

	lws_usec_t			timeout_us;
	int				max_log_lines;
	int				tsi;

	const struct lws_role_ops	*ops; /* NULL is raw file */

	uint8_t				disable_ctrlc;
	uint8_t				pty_mode;

	const char			*cgroup_name_suffix;
	int				*p_cgroup_ret;
};

/**
 * lws_spawn_piped() - spawn a child process with stdxxx redirected
 *
 * \p lspi: info struct describing details of spawn to create
 *
 * This spawns a child process managed in the lsp object and with attributes
 * set in the arguments.  The stdin/out/err streams are redirected to pipes
 * which are instantiated into wsi that become child wsi of \p parent if non-
 * NULL.  .opaque_user_data on the stdwsi created is set to point to the
 * lsp object, so this can be recovered easily in the protocol handler.
 *
 * If \p owner is non-NULL, successful spawns join the given dll2 owner in the
 * original process.
 *
 * If \p timeout is non-zero, successful spawns register a sul with the us-
 * resolution timeout to callback \p timeout_cb, in the original process.
 *
 * Returns 0 if the spawn went OK or nonzero if it failed and was cleaned up.
 * The spawned process continues asynchronously and this will return after
 * starting it if all went well.
 */
LWS_VISIBLE LWS_EXTERN struct lws_spawn_piped *
lws_spawn_piped(const struct lws_spawn_piped_info *lspi);

/*
 * lws_spawn_piped_kill_child_process() - attempt to kill child process
 *
 * \p lsp: child object to kill
 *
 * Attempts to signal the child process in \p lsp to terminate.
 */
LWS_VISIBLE LWS_EXTERN int
lws_spawn_piped_kill_child_process(struct lws_spawn_piped *lsp);

/**
 * lws_spawn_piped_destroy() - let go of a spawn, whatever its child is doing
 *
 * \p lsp: pointer to the spawn object pointer, which is set to NULL
 *
 * Destroys the spawn object and closes its stdwsi, without the reap
 * callback: any stdwsi that finishes closing after this call no longer
 * carries the spawn's \p opaque.  Use it when the owner is going and can no
 * longer take the callback, eg, in PROTOCOL_DESTROY.
 *
 * A child that has not been collected yet is sent SIGTERM if nobody asked
 * him to go already, and lws keeps collecting him in the background after
 * the spawn object is gone, sending SIGKILL to his process group if he is
 * still there a few seconds later, so he cannot linger as a zombie or keep
 * running untracked.  (On Windows the child's job object is closed, which
 * ends him and his tree.)
 *
 * The spawn's stdwsi and timers are on the service thread info.tsi, and with
 * LWS_MAX_SMP > 1, this must be called there, eg, from a callback of a wsi on
 * that thread, or before or after the service threads run: their callbacks
 * may be using the spawn on that thread meanwhile.  From another thread, get
 * there first with lws_wsi_handoff() or a timer on info.tsi.  A vhost's
 * PROTOCOL_DESTROY is fine, since nothing of the vhost's is left to call back
 * by then.
 */
LWS_VISIBLE LWS_EXTERN void
lws_spawn_piped_destroy(struct lws_spawn_piped **lsp);

/**
 * lws_spawn_get_stdwsi_open_count() - return stdwsi unclosed count
 *
 * \p lsp: the spawn object
 *
 * Returns number of stdwsi left unclosed on the lsp.
 */
LWS_VISIBLE LWS_EXTERN int
lws_spawn_get_stdwsi_open_count(struct lws_spawn_piped *lsp);

/**
 * lws_spawn_stdwsi_closed() - inform the spawn one of its stdxxx pipes closed
 *
 * \p lsp: the spawn object
 * \p wsi: the wsi that is closing
 *
 * When you notice one of the spawn stdxxx pipes closed, inform the spawn
 * instance using this api.  When it sees all three have closed, it will
 * automatically try to reap the child process.
 *
 * This is the mechanism whereby the spawn object can understand its child
 * has closed.
 *
 * Returns non-zero if there are no more stdwsi to wait for.
 */
LWS_VISIBLE LWS_EXTERN int
lws_spawn_stdwsi_closed(struct lws_spawn_piped *lsp, struct lws *wsi);

/*
 * lws_spawn_closedown_stdwsis() - forcibly close the spawner side of stdwsi pipes
 *
 * \p lsp: the spawn object
 *
 * Closes the spawner side of all the stdwsi for an lsp that are still open.
 */
LWS_VISIBLE LWS_EXTERN void
lws_spawn_closedown_stdwsis(struct lws_spawn_piped *lsp);

/**
 * lws_spawn_get_stdfd() - return std channel index for stdwsi
 *
 * \p wsi: the wsi
 *
 * If you know wsi is a stdwsi from a spawn, you can determine its original
 * channel index / fd before the pipes replaced the default fds.  It will return
 * one of 0 (STDIN), 1 (STDOUT) or 2 (STDERR).  You can handle all three in the
 * same protocol handler and then disambiguate them using this api.
 */
LWS_VISIBLE LWS_EXTERN int
lws_spawn_get_stdfd(struct lws *wsi);

/**
 * lws_spawn_get_fd_stdxxx() - return fd belonging to lws side of spawn stdxxx
 *
 * \p lsp: the opaque pointer returned from lws_spawn()
 * \p std_idx: 0 (stdin write side), 1 (stdout read side), 2 (stderr read side)
 *
 * Lets you get the fd for writing to the spawned process stdin, or reading from
 * the spawned process stdout and stderr.
 */
LWS_VISIBLE LWS_EXTERN lws_filefd_type
lws_spawn_get_fd_stdxxx(struct lws_spawn_piped *lsp, int std_idx);

/**
 * lws_spawn_get_cgroup_path() - return the dir of the child's cgroup
 *
 * \p lsp: the opaque pointer returned from lws_spawn()
 *
 * Returns the path of the cgroup dir the spawn was given, eg
 * "/sys/fs/cgroup/system.slice/sai-builder.service/inst-xyz", or NULL if it
 * has none: it wasn't spawned with a cgroup_name_suffix, the cgroup couldn't
 * be made, or the platform isn't Linux.
 *
 * It lets the caller read the cgroup's own accounting while the child runs,
 * eg, its cpu.stat, memory.current, io.stat and the cpu, io and memory
 * .pressure files, rather than wait for the totals in lws_spawn_resource_us_t
 * when it's reaped.  The string belongs to the lsp and the dir goes away when
 * the child is reaped, so it's only good until then.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_spawn_get_cgroup_path(struct lws_spawn_piped *lsp);

/**
 * lws_spawn_prepare_self_cgroup() - Create lws parent cgroup
 *
 * \p user: NULL, or the user name that will use the toplevel cgroup
 * \p group: NULL, or the group name that will use the toplevel cgroup
 *
 * This helper should be called once at startup by a process that has root
 * privileges.  It moves the process down into an "lws" leaf of its own
 * cgroup, so the cgroup has no processes of its own and can hand the cpu,
 * memory, pids and io controllers it has to the cgroups children are made
 * in beside the leaf.  Each child is then a domain cgroup of its own: its
 * memory is accounted and its OOM kills counted, see lws_spawn_resource_us_t,
 * and its processes can be listed.
 *
 * After this has been called successfully, the process can drop privileges
 * to a non-root user, and subsequent calls to lws_spawn_piped() with a
 * cgroup_name_suffix will succeed as long as that user has write permission
 * in the master cgroup directory (which is arranged via chown).
 *
 * If the process can't move, it stays where it is and children get threaded
 * cgroups under it, which share out cpu but can't account memory: their
 * memory is measured by walking the process tree instead.
 *
 * Returns 0 on success. On non-Linux platforms, it's a no-op that returns 1.
 */
LWS_VISIBLE LWS_EXTERN int
lws_spawn_prepare_self_cgroup(const char *user, const char *group);

/**
 * lws_spawn_get_self_cgroup() - Return current process cgroup name
 *
 * \p cgroup: buffer to take cgroup name
 * \p max: max size of cgroup buffer
 *
 * Helper stores cgroup name of current process into the buffer.
 * Returns 0 on success or 1 if failed.
 *
 * Returned name is a fragment like "system.slice/sai-builder.service"
 */
LWS_VISIBLE LWS_EXTERN int
lws_spawn_get_self_cgroup(char *cgroup, size_t max);

#endif

struct lws_fsmount {
	const char	*layers_path;	/* where layers live */
	const char	*overlay_path;	/* where overlay instantiations live */

	char		mp[256];	/* mountpoint path */
	char		ovname[64];	/* unique name for mount instance */
	char		distro[64];	/* unique name for layer source */

#if defined(__linux__)
	const char	*layers[4];	/* distro layers, like "base", "env" */
#endif
};

/**
 * lws_fsmount_mount() - Mounts an overlayfs stack of layers
 *
 * \p fsm: struct lws_fsmount specifying the mount layout
 *
 * This api is able to assemble up to 4 layer directories on to a mountpoint
 * using overlayfs mount (Linux only).
 *
 * Set fsm.layers_path to the base dir where the layers themselves live, the
 * entries in fsm.layers[] specifies the relative path to the layer, comprising
 * fsm.layers_path/fsm.distro/fsm.layers[], with [0] being the deepest, earliest
 * layer and the rest being progressively on top of [0]; NULL indicates the
 * layer is unused.
 *
 * fsm.overlay_path is the base path of the overlayfs instantiations... empty
 * dirs must exist at
 *
 * fsm.overlay_path/overlays/fsm.ovname/work
 * fsm.overlay_path/overlays/fsm.ovname/session
 *
 * Set fsm.mp to the path of an already-existing empty dir that will be the
 * mountpoint, this can be whereever you like.
 *
 * Overlayfs merges the union of all the contributing layers at the mountpoint,
 * the mount is writeable but the layer themselves are immutable, all additions
 * and changes are stored in
 *
 * fsm.overlay_path/overlays/fsm.ovname/session
 *
 * Returns 0 if mounted OK, nonzero if errors.
 *
 * fsm.ovname, fsm.distro and the fsm.layers[] entries are pasted both into the
 * overlayfs mount option string and into a path that is recursively deleted,
 * so they must consist only of [A-Za-z0-9._-] and may not be "." or "..";
 * anything else is rejected with a nonzero return.
 *
 * Retain fsm for use with unmounting.
 */
LWS_VISIBLE LWS_EXTERN int
lws_fsmount_mount(struct lws_fsmount *fsm);

/**
 * lws_fsmount_unmount() - Unmounts an overlayfs dir
 *
 * \p fsm: struct lws_fsmount specifying the mount layout
 *
 * Unmounts the mountpoint in fsm.mp.
 *
 * Delete fsm.overlay_path/overlays/fsm.ovname/session to permanently eradicate
 * all changes from the time the mountpoint was in use.
 *
 * Returns 0 if unmounted OK.
 */
LWS_VISIBLE LWS_EXTERN int
lws_fsmount_unmount(struct lws_fsmount *fsm);

#define LWS_MINILEX_FAIL -1
#define LWS_MINILEX_CONTINUE 0
#define LWS_MINILEX_MATCH 1

/**
 * lws_minilex_parse() - stateful matching vs lws minilex tables
 *
 * \p lex: the start of the precomputed minilex table
 * \p ps: pointer to the int16_t that holds the parsing state (init to 0)
 * \p c: the next incoming character to parse
 * \p match: pointer to take the match
 *
 * Returns either
 *
 *  - LWS_MINILEX_FAIL if there is no way to match the characters seen,
 * this is sticky for additional characters until the *ps is reset to 0.
 *
 *  - LWS_MINILEX_CONTINUE if the character could be part of a match but more
 *    are required to see if it can match
 *
 *  - LWS_MINILEX_MATCH and *match is set to the match index if there is a
 *    valid match.
 *
 * In cases where the match is ambiguous, eg, we saw "right" and the possible
 * matches are "right" or "right-on", LWS_MINILEX_CONTINUE is returned.  To
 * allow it to match on the complete-but-ambiguous token, if the caller sees
 * a delimiter it can call lws_minilex_parse() again with c == 0.  This will
 * either return LWS_MINILEX_MATCH and set *match to the smaller ambiguous
 * match, or return LWS_MINILEX_FAIL.
 */
LWS_VISIBLE LWS_EXTERN int
lws_minilex_parse(const uint8_t *lex, int16_t *ps, const uint8_t c,
			int *match);

/*
 * Reports the number of significant bits (from the left) that is needed to
 * represent u.  So if u is 0x80, result is 8.
 */

LWS_VISIBLE LWS_EXTERN unsigned int
lws_sigbits(uintptr_t u);

/**
 * lws_wol() - broadcast a magic WOL packet to MAC, optionally binding to if IP
 *
 * \p ctx: The lws context
 * \p ip_or_NULL: The IP address to bind to at the client side, to send the
 *                magic packet on.  If NULL, the system chooses, probably the
 *                interface with the default route.
 * \p mac_6_bytes: Points to a 6-byte MAC address to direct the magic packet to
 */
LWS_VISIBLE LWS_EXTERN int
lws_wol(struct lws_context *ctx, const char *ip_or_NULL, uint8_t *mac_6_bytes);

/*
 * Writing html into a buffer
 *
 * Markup that is the caller's own goes in with lws_html_w_printf(), anything
 * from elsewhere, eg, an SSID anyone nearby can choose, with lws_html_w_text()
 * or lws_html_w_urlarg(), which escape it.  Once something didn't fit, nothing
 * more is written and .full is set, so a truncated document is never used.
 */

typedef struct lws_html_w {
	char			*p;	/* where the next is written */
	char			*end;	/* the end of the buffer */
	char			full;	/* something didn't fit */
} lws_html_w_t;

/**
 * lws_html_w_init() - start writing html into a buffer
 *
 * \param w: the writer
 * \param buf: the buffer
 * \param len: its size
 *
 * What is written is always NUL-terminated.
 */
LWS_VISIBLE LWS_EXTERN void
lws_html_w_init(lws_html_w_t *w, char *buf, size_t len);

/**
 * lws_html_w_printf() - write the caller's own markup
 *
 * \param w: the writer
 * \param fmt: printf format
 *
 * Only for the caller's own markup: anything from elsewhere must be written
 * with lws_html_w_text() or lws_html_w_urlarg().
 */
LWS_VISIBLE LWS_EXTERN void
lws_html_w_printf(lws_html_w_t *w, const char *fmt, ...) LWS_FORMAT(2);

/**
 * lws_html_w_text() - write text, as text
 *
 * \param w: the writer
 * \param s: the text, or NULL for none
 * \param max: the most of s to write, eg, the size of the array it's in
 *
 * What html gives meaning to, including both kinds of quote, is escaped, so it
 * can go in an element or in a quoted attribute, and control characters are
 * replaced with '?', so it's only ever shown as text.
 */
LWS_VISIBLE LWS_EXTERN void
lws_html_w_text(lws_html_w_t *w, const char *s, size_t max);

/**
 * lws_html_w_urlarg() - write text as the value of a url argument
 *
 * \param w: the writer
 * \param s: the text, or NULL for none
 * \param max: the most of s to write
 *
 * Everything except a-z, A-Z, 0-9, '-', '_', '.' and '~' is %-encoded, so it
 * can go in a quoted href, eg, href="?set=<s>", and comes back as it was from
 * lws_urldecode().
 */
LWS_VISIBLE LWS_EXTERN void
lws_html_w_urlarg(lws_html_w_t *w, const char *s, size_t max);

/**
 * lws_html_w_len() - how much html was written
 *
 * \param w: the writer
 * \param buf: the buffer given to lws_html_w_init()
 *
 * Returns the length of the html, or -1 if something didn't fit.
 */
LWS_VISIBLE LWS_EXTERN int
lws_html_w_len(const lws_html_w_t *w, const char *buf);
