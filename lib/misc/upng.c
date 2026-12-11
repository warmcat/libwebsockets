/*
 * LWS PNG -- derived from uPNG -- derived from LodePNG version 20100808
 * Stateful, linewise PNG decode requiring ~36KB fixed heap
 *
 * Copyright (c) 2005-2010 Lode Vandevenne (LodePNG)
 * Copyright (c) 2010 Sean Middleditch (uPNG)
 * Copyright (c) 2021 Andy Green <andy@warmcat.com> (Stateful, incremental)
 *
 * This software is provided 'as-is', without any express or implied
 * warranty. In no event will the authors be held liable for any damages
 * arising from the use of this software.

 * Permission is granted to anyone to use this software for any purpose,
 * including commercial applications, and to alter it and redistribute it
 * freely, subject to the following restrictions:
 *
 *   1. The origin of this software must not be misrepresented; you must not
 *      claim that you wrote the original software. If you use this software
 *      in a product, an acknowledgment in the product documentation would be
 *	appreciated but is not required.
 *
 *   2. Altered source versions must be plainly marked as such, and must not be
 *	misrepresented as being the original software.
 *
 *   3. This notice may not be removed or altered from any source
 *	distribution.
 *
 *  AG: The above notice is the ZLIB license, libpng also uses it.
 *
 * This version was rewritten from the upng project's fork of lodepng and
 * adapted to be a stateful stream parser.  This rewrite retains the ZLIB
 * license of the source material for simplicity.
 *
 * That allows it to use a fixed 32KB ringbuffer to hold decodes, and
 * incrementally decode chunks into it as we want output lines that are not yet
 * present there.  The input png nor the output bitmap need to be all in one
 * place at one time.
 */

#include <private-lib-core.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/*
 * PNG itself allows dimensions up to 2^31 - 1, which as a line buffer is
 * meaningless for us: we're a streaming decoder for embedded display lists and
 * the line pair buffer is allocated up-front from the IHDR alone.  Cap what we
 * accept at the same limits the jpeg decoder uses, so a 25-byte hostile header
 * can't ask for a multi-GB allocation.
 */

#define LWS_UPNG_MAX_WIDTH	16384
#define LWS_UPNG_MAX_HEIGHT	16384

typedef enum upng_color {
	LWS_UPNG_LUM		= 0,
	LWS_UPNG_RGB		= 2,
	LWS_UPNG_LUMA		= 4,
	LWS_UPNG_RGBA		= 6
} upng_color;

struct upng_unfline {
	uint8_t			*recon;
	const uint8_t		*scanline;
	const uint8_t		*precon;
	uint8_t			filterType;
	unsigned int		bypp;
	unsigned int		bypl;

	uint8_t			*lines; /* two of bypl, then one of expl */
	unsigned int		bpp;
	unsigned int		expl; /* see upng_line_extra() */

	unsigned int		y;
	unsigned long		sp;

	char			alt;
};

typedef enum {
	UOF_MAGIC,
	UOF_SKIP,
	UOF_TYPE4,
	UOF_WIDTH4,
	UOF_HEIGHT4,
	UOF_CDEPTH,
	UOF_CTYPE,
	UOF_ONLY_ZERO3,
	UOF_SKIP4,

	UOF_CHUNK_LEN,
	UOF_CHUNK_TYPE,
	UOF_INSIDE,

	UOF_SKIP_CHUNK_LEN,
} upng_outer_framing_t;



/*
 * The inflate sliding window, 32KB, and some margin... but a match can't
 * reach back further than what was decoded so far, so an image whose whole
 * decoded data is smaller only needs that much
 */
#define UPNG_INF_WINDOW		(32768 + 512)

struct lws_upng_t {
	struct upng_unfline	u;
	/*
	 * The inflator, its window and line pair are one allocation, only made
	 * when the image data starts: until then, eg, while only the header is
	 * wanted for the layout, the upng costs just this struct
	 */
	inflator_ctx_t		*inf;

	unsigned int		width;
	unsigned int		height;

	upng_color		color_type;
	unsigned int		color_depth;
	lws_upng_format_t	format;

	const uint8_t		*chunk;

	int			sctr;
	uint32_t		acc;

	uint32_t		chunklen;
	uint32_t		ctype;

	upng_outer_framing_t	of;

	/*
	 * Nonzero once any FATAL has been returned, and it is that FATAL:
	 * every later call returns it again without touching anything.  The
	 * framing and inflate states are not left anywhere a later call can
	 * safely carry on from, eg, a bad signature byte leaves the magic
	 * index past the one it failed at.
	 */
	lws_stateful_ret_t	failed;

	/*
	 * The zlib header, and how much of it has come: not sctr, which the
	 * chunk headers between the IDATs it may be cut into count with
	 */
	uint16_t		zlib;
	uint8_t			zlib_seen;

	uint8_t			no_more_input;
	char			hold_at_metadata;
};

static lws_stateful_ret_t
lws_upng_decode(lws_upng_t *upng, const uint8_t **buf, size_t *size);

/*
 * Pixels of less than 8 bits are packed into the line's bytes.  They are
 * given a byte each, scaled so that the most they can be is 255, which is
 * what lws_upng_get_pixelsize() says of them: so past the line pair there is
 * a third line, of the width, that they are expanded into.
 */

static unsigned int
upng_line_extra(const lws_upng_t *u)
{
	return u->u.bpp < 8 ? u->width : 0;
}

static int
paeth(int a, int b, int c)
{
	int p = a + b - c;
	int pa = p > a ? p - a : a - p;
	int pb = p > b ? p - b : b - p;
	int pc = p > c ? p - c : c - p;

	if (pa <= pb && pa <= pc)
		return a;

	if (pb <= pc)
		return b;

	return c;
}

static lws_stateful_ret_t
unfilter_scanline(lws_upng_t *u)
{
	struct upng_unfline *uf = &u->u;
	unsigned long i;

	switch (uf->filterType) {
	case 0: /* None */
		for (i = 0; i < uf->bypl; i++)
			uf->recon[i] = lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size);
		break;
	case 1: /* Sub */
		for (i = 0; i <  uf->bypp; i++)
			uf->recon[i] = lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size);

		for (i = uf->bypp; i < uf->bypl; i++)
			uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) +
				uf->recon[i - uf->bypp]);
		break;
	case 2: /* Up */
		if (uf->y)
			for (i = 0; i < uf->bypl; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) + uf->precon[i]);
		else
			for (i = 0; i < uf->bypl; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size));
		break;
	case 3: /* Average */
		if (uf->y) {
			for (i = 0; i < uf->bypp; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) + uf->precon[i] / 2);
			for (i = uf->bypp; i < uf->bypl; i++)
				uf->recon[i] = (uint8_t)
					(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) +
					((uf->recon[i - uf->bypp] +
							uf->precon[i]) / 2));
		} else {
			for (i = 0; i < uf->bypp; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size));
			for (i = uf->bypp; i < uf->bypl; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) +
					uf->recon[i - uf->bypp] / 2);
		}
		break;
	case 4: /* Paeth */
		if (uf->y) {
			for (i = 0; i < uf->bypp; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) +
					paeth(0, uf->precon[i], 0));
			for (i = uf->bypp; i < uf->bypl; i++)
				uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) +
					paeth(uf->recon[i - uf->bypp],
							uf->precon[i],
							uf->precon[i - uf->bypp]));
			break;
		}

		for (i = 0; i < uf->bypp; i++)
			uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size));
		for (i = uf->bypp; i < uf->bypl; i++)
			uf->recon[i] = (uint8_t)(lws_upng_win(u->inf, (uf->sp + i) % u->inf->info_size) +
				paeth(uf->recon[i - uf->bypp], 0, 0));
		break;
	default:
		lwsl_err("%s: line start is broken %d\n", __func__,
				uf->filterType);
		return LWS_SRET_FATAL + 12;
	}

	u->inf->consumed_linear += uf->bypl;

	return LWS_SRET_OK;
}

static lws_stateful_ret_t
upng_emit_line(lws_upng_t *u, const uint8_t **ppix, const uint8_t **pos,
	       size_t *size, char hold_at_metadata)
{
	struct upng_unfline	*uf = &u->u;
	lws_stateful_ret_t	ret = LWS_SRET_OK;

	u->hold_at_metadata = hold_at_metadata;

	if (u->height && uf->y >= u->height)
		goto out;

	/*
	 * The decoder emits into the 32KB window ringbuffer, if we don't
	 * already have at least one line's worth of output in there, we'll
	 * have to do more inflation... which is all there is to do until the
	 * image data has started, and the inflator exists
	 */

	if (!u->inf ||
	    u->inf->outpos_linear - u->inf->consumed_linear < uf->bypl + 1) {
		ret = lws_upng_decode(u, pos, size);
		if ((!*size && ret == LWS_SRET_WANT_INPUT) ||
		    (ret & (LWS_SRET_FATAL | LWS_SRET_YIELD)) ||
		    !u->inf || !u->inf->outpos_linear)
			return ret;

		assert(u->inf->info_size);
		assert(uf->bypl + 1);
	}

	if (u->inf->outpos_linear - u->inf->consumed_linear < uf->bypl + 1)
		return ret;

	uf->precon	= uf->alt ? uf->lines : uf->lines + uf->bypl;
	uf->recon	= uf->alt ? uf->lines + uf->bypl : uf->lines;
	*ppix		= uf->recon;
	uf->filterType	= lws_upng_win(u->inf, u->inf->consumed_linear %
					      u->inf->info_size);
	u->inf->consumed_linear++;
	uf->sp		= u->inf->consumed_linear % u->inf->info_size;

	if (unfilter_scanline(u) != LWS_SRET_OK) {
		ret = LWS_SRET_FATAL + 13;

		goto out;
	}

	if (uf->expl) {
		unsigned int max = (1u << uf->bpp) - 1, x, bit;
		uint8_t *ex = uf->lines + 2 * uf->bypl;

		for (x = 0; x < u->width; x++) {
			bit = x * uf->bpp;
			ex[x] = (uint8_t)((((unsigned int)uf->recon[bit >> 3] >>
				(8 - uf->bpp - (bit & 7))) & max) * (255 / max));
		}

		*ppix = ex;
	}

out:
	uf->alt ^= 1;
	uf->y++;

	return ret;
}

lws_stateful_ret_t
lws_upng_emit_next_line(lws_upng_t *u, const uint8_t **ppix,
		    const uint8_t **pos, size_t *size, char hold_at_metadata)
{
	lws_stateful_ret_t r;

	if (ppix)
		*ppix = NULL;
	if (!u || !ppix || !pos || !size)
		return LWS_SRET_FATAL + 100;

	if (u->failed)
		return u->failed;

	r = upng_emit_line(u, ppix, pos, size, hold_at_metadata);
	if (r & LWS_SRET_FATAL) {
		/* see ->failed: there is no coming back from it */
		u->failed = r;
		*ppix = NULL; /* eg, a line whose unfilter failed */
	}

	return r;
}

static lws_upng_format_t
determine_format(lws_upng_t* upng) {
	switch (upng->color_type) {
	case LWS_UPNG_LUM:
		switch (upng->color_depth) {
		case 1:
			return LWS_UPNG_LUMINANCE1;
		case 2:
			return LWS_UPNG_LUMINANCE2;
		case 4:
			return LWS_UPNG_LUMINANCE4;
		case 8:
			return LWS_UPNG_LUMINANCE8;
		default:
			return LWS_UPNG_BADFORMAT;
		}
	case LWS_UPNG_RGB:
		switch (upng->color_depth) {
		case 8:
			return LWS_UPNG_RGB8;
		case 16:
			return LWS_UPNG_RGB16;
		default:
			return LWS_UPNG_BADFORMAT;
		}
	case LWS_UPNG_LUMA:
		/* PNG has it at 8 and 16 bits only: there is no packed form */
		switch (upng->color_depth) {
		case 8:
			return LWS_UPNG_LUMINANCE_ALPHA8;
		default:
			return LWS_UPNG_BADFORMAT;
		}
	case LWS_UPNG_RGBA:
		switch (upng->color_depth) {
		case 8:
			return LWS_UPNG_RGBA8;
		case 16:
			return LWS_UPNG_RGBA16;
		default:
			return LWS_UPNG_BADFORMAT;
		}
	default:
		return LWS_UPNG_BADFORMAT;
	}
}

static const uint8_t magic[] = { 137, 80, 78, 71, 13, 10, 26, 10 };

static lws_stateful_ret_t
lws_upng_decode(lws_upng_t* u, const uint8_t **_pos, size_t *_size)
{
	const uint8_t *pos = _pos ? *_pos : NULL, *end = pos + (_size ? *_size : 0);
	lws_stateful_ret_t r = LWS_SRET_FATAL + 60;
	size_t m;

	/*
	 * Once we are into the deflate data, the inflater may still have
	 * output to give (eg, the rest of a back-reference) even when there
	 * is no new input, so we let it run then as well
	 */

	while (!u->no_more_input &&
	       (pos < end || (u->of == UOF_INSIDE && u->inf &&
			      u->inf->subsequent))) {
		switch (u->of) {
		case UOF_MAGIC:
			if (*pos++ != magic[u->sctr++])
				return LWS_SRET_FATAL + 17;
			if (u->sctr == sizeof(magic)) {
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_SKIP:
			pos++;
			if (++u->sctr == 4) {
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_TYPE4:
			u->acc = (u->acc << 8) | *pos++;
			if (++u->sctr == 4) {
				if (u->acc != LWS_FOURCC('I','H','D','R'))
					return LWS_SRET_FATAL + 18;
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_WIDTH4:
			u->acc = (u->acc << 8) | *pos++;
			if (++u->sctr == 4) {
				u->width = u->acc;
				if (!u->acc || u->acc > LWS_UPNG_MAX_WIDTH)
					return LWS_SRET_FATAL + 18;
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_HEIGHT4:
			u->acc = (u->acc << 8) | *pos++;
			if (++u->sctr == 4) {
				u->height = u->acc;
				if (!u->acc || u->acc > LWS_UPNG_MAX_HEIGHT)
					return LWS_SRET_FATAL + 21;
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_CDEPTH:
			u->color_depth =*pos++;
			u->of++;
			break;

		case UOF_CTYPE:
			u->color_type = *pos++;
			//lwsl_notice("w %d, h %d, depth %d, type %d\n",
			//		u->width, u->height,
			//		u->color_depth, u->color_type);
			u->format = determine_format(u);
			if (u->format == LWS_UPNG_BADFORMAT)
				return LWS_SRET_FATAL + 19;
			u->of++;
			break;

		case UOF_ONLY_ZERO3:
			if (*pos++)
				return LWS_SRET_FATAL + 20;
			if (++u->sctr == 3) {
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_SKIP4:
			pos++;
			if (++u->sctr != 4)
				break;

			/* takes us to +33 */

			u->u.bpp	 = lws_upng_get_bpp(u);
			if (!u->u.bpp || u->width >= (UINT_MAX / u->u.bpp))
				return LWS_SRET_FATAL + 14;

			u->u.y		= 0;
			u->u.bypp	= (u->u.bpp + 7) / 8;
			/* the line as the file has it, packed if under 8 bpp */
			u->u.bypl	= (u->width * u->u.bpp + 7) / 8;
			u->u.expl	= upng_line_extra(u);

			u->u.alt	= 0; /* which of the two lines to write to */

			u->of++;
			u->sctr = 0;
			break;

		case UOF_CHUNK_LEN:
			if (!u->inf) {
				size_t ims, win = UPNG_INF_WINDOW, units, n;
				uint64_t all;

				/*
				 * Confirm the line-pair + window arithmetic
				 * can't wrap *before* we evaluate it.  width
				 * and bpp are already capped at IHDR, this is
				 * belt-and-braces on the allocation size.
				 */

				if (u->u.bypl > UINT_MAX / 2 ||
				    UPNG_INF_WINDOW + sizeof(inflator_ctx_t) +
							u->u.expl >
					      UINT_MAX - (u->u.bypl * 2)) {
					lwsl_err("%s: ims overflow\n",
						 __func__);

					return LWS_SRET_FATAL + 27;
				}

				/*
				 * Non-interlaced, which is all we accept, the
				 * decoded data is a filter byte and at most
				 * bypl for each line
				 */
				all = (uint64_t)u->height *
				      ((uint64_t)u->u.bypl + 1);
				if (all < win)
					win = (size_t)all;

				/*
				 * A line is unfiltered out of the window once
				 * all of it is there, so it has to fit: one
				 * that does not would have been written over
				 * before it was read
				 */
				if ((uint64_t)u->u.bypl + 1 > win) {
					lwsl_notice("%s: line of %u is longer "
						    "than the window\n",
						    __func__, u->u.bypl);

					return LWS_SRET_FATAL + 28;
				}

				/*
				 * The decoder state and the two lines are one
				 * allocation, a few KB; the window, which is
				 * most of it, is in 1KB pieces if it must be
				 */
				ims = sizeof(inflator_ctx_t) +
				      (size_t)(u->u.bypl * 2) + u->u.expl;

				/*
				 * We must publish how much of the caller's
				 * buffer we consumed, even on this early exit,
				 * or he will replay bytes we already ate into
				 * a different parser state
				 */

				if (u->hold_at_metadata) {
					r = LWS_SRET_AWAIT_RETRY;
					goto bail;
				}

				u->inf = (inflator_ctx_t *)lws_malloc(ims,
								     __func__);
				if (!u->inf) {
					lwsl_notice("%s: inf malloc %u OOM\n",
						__func__, (unsigned int)ims);

					/*
					 * As above, publish what we consumed.
					 * The caller may call again later,
					 * when we retry the allocation before
					 * eating any more
					 */
					r = LWS_SRET_YIELD;
					goto bail;
				}
				memset(u->inf, 0, sizeof(*u->inf));

				units = (win + LWS_UPNG_WIN_UNIT - 1) >>
						LWS_UPNG_WIN_UNIT_SHIFT;
				u->inf->out_fb = lws_fragbuf_create(units,
							LWS_UPNG_WIN_UNIT);
				if (!u->inf->out_fb) {
					lwsl_notice("%s: window %u OOM\n",
						__func__, (unsigned int)win);
					lws_free_set_NULL(u->inf);
					r = LWS_SRET_YIELD;
					goto bail;
				}
				for (n = 0; n < units; n++)
					u->inf->out_u[n] = lws_fragbuf_unit(
							u->inf->out_fb, n);

				u->inf->info_size = (unsigned int)win;
				u->inf->outlen	= (unsigned int)win;
				u->inf->bypl	= u->u.bypl;
				u->inf->state	= UPNS_ID_BL_GB_DONE;
				u->inf->upng	= u;

				u->u.lines	= (uint8_t *)&u->inf[1];
			}
			u->chunklen = (u->chunklen << 8) | *pos++;
			if (++u->sctr == 4) {
				u->of++;
				u->sctr = 0;
			}
			break;

		case UOF_CHUNK_TYPE:
			u->ctype = (u->ctype << 8) | *pos++;
			if (++u->sctr != 4)
				break;
			u->sctr = 0;
			if (u->ctype == LWS_FOURCC('I','E','N','D')) {
				u->no_more_input = 1;
				break;
			}
			if (u->ctype != LWS_FOURCC('I','D','A','T')) {
				/*
				 * A PLTE says it is critical, and is only so
				 * for a palette image, which we do not accept:
				 * in an RGB one it is a suggested palette
				 */
				if (!(u->ctype & (32 << 24)) &&
				    u->ctype != LWS_FOURCC('P','L','T','E'))
					/* says it is critical... */
					 return LWS_SRET_FATAL + 27;

				u->chunklen += 4; /* chunk-end CRC */

				/* noncritical, skip */
				u->of = UOF_SKIP_CHUNK_LEN;
				break;
			}

			/*
			 * It's a usable IDAT, of any length: the zlib stream
			 * is cut into IDATs wherever the encoder liked, which
			 * can be after one byte of it or none
			 */

			u->of++;
			break;

		case UOF_INSIDE:
			if (!u->chunklen) {
				/* an empty IDAT, or the end of a short one */
				u->chunklen = 4; /* skip the 32-bit CRC */
				u->of = UOF_SKIP_CHUNK_LEN;
				break;
			}

			if (!u->inf->subsequent) {
				/*
				 * The image data starts with the 2-byte zlib
				 * header, which may come split over any number
				 * of calls, and of IDATs.  Collect and check it
				 * before the inflater sees any of the data.
				 */

				u->zlib = (uint16_t)((u->zlib << 8) | *pos++);
				u->chunklen--;
				if (++u->zlib_seen != 2)
					break;

				if (u->zlib % 31)
					return LWS_SRET_FATAL + 31;

				if (((u->zlib >> 8) & 15) != 8 ||
				    ((u->zlib >> 12) & 15) > 7)
					return LWS_SRET_FATAL + 31;

				if ((u->zlib >> 5) & 1)
					return LWS_SRET_FATAL + 31;

				u->inf->subsequent = 1;
				break;
			}

			/*
			 * Lend the inflater what the caller gave us of this
			 * IDAT's data.  It must not keep a pointer into the
			 * caller's buffer after we return, so afterwards we
			 * take back the whole bytes it is finished with, and
			 * keep only its bit offset into the next byte, which
			 * the caller will present again at *_pos
			 */

			m = lws_ptr_diff_size_t(end, pos);
			if (m > u->chunklen)
				m = u->chunklen;

			u->inf->in	= pos;
			u->inf->inpos	= 0;
			u->inf->inlen	= m;

			r = _lws_upng_inflate_data(u->inf);

			m = u->inf->bp >> 3;
			if (m > u->inf->inlen)
				m = u->inf->inlen;
			if (m)
				pos += m;
			u->chunklen	= u->chunklen - (uint32_t)m;
			u->inf->bp	-= m << 3;
			u->inf->in	= NULL;
			u->inf->inlen	= 0;

			if (r != LWS_SRET_WANT_INPUT)
				/* eg, WANT_OUTPUT, or FATAL */
				goto bail;

			/*
			 * It used all we lent it: either the IDAT or the
			 * caller's buffer is finished (or both)
			 */

			if (!u->chunklen) {
				u->chunklen = 4; /* skip the 32-bit CRC */
				u->of = UOF_SKIP_CHUNK_LEN;
				break;
			}

			goto bail;

		case UOF_SKIP_CHUNK_LEN:
			pos++;
			if (!--u->chunklen) {
				u->of = UOF_CHUNK_LEN;
				u->sctr = 0;
				break;
			}
			break;
		}
	}

	r = LWS_SRET_OK;
	if (!u->no_more_input) {
		lwsl_notice("%s: PNG says WANT_INPUT\n", __func__);
		r = LWS_SRET_WANT_INPUT;
	}

bail:
	if (_pos)
		*_pos = pos;
	if (_size)
		*_size = lws_ptr_diff_size_t(end, pos);

	return r;
}

lws_upng_t *
lws_upng_new(void)
{
	lws_upng_t* upng;

	upng = (lws_upng_t*)lws_zalloc(sizeof(lws_upng_t), __func__);
	if (upng == NULL)
		return NULL;

	upng->color_type = LWS_UPNG_RGBA;
	upng->color_depth = 8;
	upng->format = LWS_UPNG_RGBA8;

	upng->of = UOF_MAGIC;
	upng->sctr = 0;

	return upng;
}

#if defined(LWS_WITH_FOOTPRINT)
size_t
lws_upng_heap(lws_upng_t *u)
{
	if (!u)
		return 0;

	/* the window's pieces are 1KB each, so round up to them */
	return lws_fp_heap(u, sizeof(*u)) +
	       (u->inf ? lws_fp_heap(u->inf, sizeof(inflator_ctx_t) +
					     (size_t)(u->u.bypl * 2) +
					     u->u.expl) +
			 (((size_t)u->inf->info_size + LWS_UPNG_WIN_UNIT - 1) &
					~(size_t)(LWS_UPNG_WIN_UNIT - 1)) : 0);
}
#endif

void
lws_upng_free(lws_upng_t** upng)
{
	if (!*upng)
		return;

	if ((*upng)->inf) {
		lws_fragbuf_destroy(&(*upng)->inf->out_fb);
		lws_free_set_NULL((*upng)->inf);
	}

	lws_free_set_NULL(*upng);
}


unsigned int
lws_upng_get_width(const lws_upng_t* upng)
{
	return upng->width;
}

unsigned int
lws_upng_get_height(const lws_upng_t* upng)
{
	return upng->height;
}

unsigned int
lws_upng_get_bpp(const lws_upng_t* upng)
{
	return lws_upng_get_bitdepth(upng) *
			lws_upng_get_components(upng);
}

unsigned int
lws_upng_get_components(const lws_upng_t* upng)
{
	switch (upng->color_type) {
	case LWS_UPNG_LUM:
		return 1;
	case LWS_UPNG_RGB:
		return 3;
	case LWS_UPNG_LUMA:
		return 2;
	case LWS_UPNG_RGBA:
		return 4;
	default:
		return 0;
	}
}

unsigned int
lws_upng_get_bitdepth(const lws_upng_t* upng)
{
	return upng->color_depth;
}

unsigned int
lws_upng_get_pixelsize(const lws_upng_t* upng)
{
	unsigned bits = lws_upng_get_bitdepth(upng) *
				lws_upng_get_components(upng);

	/*
	 * Round up to whole bytes... "bits += bits % 8" gave 2 for a 1bpp
	 * image, ie, a zero-byte pixel stride at the consumer, and did not
	 * match the (bpp + 7) / 8 bytes-per-pixel the decoder actually emits
	 */

	return ((bits + 7) / 8) * 8;
}

lws_upng_format_t
lws_upng_get_format(const lws_upng_t *upng)
{
	return upng->format;
}
