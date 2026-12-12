/*
 * lws abstract display
 *
 * Copyright (C) 2019 - 2022 Andy Green <andy@warmcat.com>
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

#if !defined(__LWS_DISPLAY_H__)
#define __LWS_DISPLAY_H__

typedef int16_t lws_display_list_coord_t;
typedef uint16_t lws_display_scalar;
typedef uint16_t lws_display_rotation_t;
typedef uint32_t lws_display_colour_t;
typedef uint16_t lws_display_palette_idx_t;

typedef struct lws_box {
	lws_fx_t		x;
	lws_fx_t		y;
	lws_fx_t		w;
	lws_fx_t		h;
} lws_box_t;

struct lws_display_state;
struct lws_display;

typedef enum {
	LWSSURF_TRUECOLOR32,
	LWSSURF_565,
	LWSSURF_PALETTE,
	LWSSURF_QUANTIZED_4BPP
} lws_surface_type_t;

typedef struct lws_surface_info {
	lws_fx_t			wh_px[2];
	lws_fx_t			wh_mm[2];
	const lws_display_colour_t	*palette;
	size_t				palette_depth;
	lws_surface_type_t		type;
	uint8_t				greyscale:1; /* line: 0 = RGBA, 1 = YA */
	uint8_t				partial:1; /* can handle partial */
	uint8_t				render_to_rgba:1; /* render to 32-bit RGBA, not 24-bit RGB */
	uint8_t				round:1; /* only the circle inscribed
						  * in the surface can be seen,
						  * eg, a round LCD: the corners
						  * of the framebuffer are not
						  * there */
	uint8_t				band:1; /* the blit can update a band
						 * of whole lines, at least 2,
						 * not only the whole surface:
						 * a blit of the band's box
						 * opens it, then its lines
						 * follow, then a zero-height
						 * blit ends it */
	int16_t				round_top; /* with .round, the
						    * surface is only the part
						    * of the round display from
						    * this line down to its
						    * bottom, eg, below a title
						    * strip: the circle is of
						    * the whole display, which
						    * is this much taller */
} lws_surface_info_t;

/**
 * lws_surface_visible_span() - the columns that can be seen across a band
 *
 * \param ic: the surface
 * \param y0: the first line of the band
 * \param y1: one past the last line of the band
 * \param x0: set to the first column visible on every line of the band
 * \param x1: set to one past the last column visible on every line of it
 *
 * On a rectangular surface that is the whole width.  On a round one, it is
 * the chord of the circle at the line of the band furthest from its middle,
 * so whatever is laid out between x0 and x1 in the band can all be seen.  If
 * the surface is only the lower part of the round display, .round_top, the
 * circle is the display's.
 *
 * Returns 0, or nonzero if no column of the band can be seen on all its lines,
 * eg, it is wholly or partly off the surface, when x0 == x1.
 */
LWS_VISIBLE LWS_EXTERN int
lws_surface_visible_span(const lws_surface_info_t *ic, int y0, int y1,
			 int *x0, int *x1);

typedef struct lws_greyscale_error {
	int16_t				rgb[1];
} lws_greyscale_error_t;

typedef struct lws_colour_error {
	int16_t				rgb[3];
} lws_colour_error_t;

typedef union {
	lws_greyscale_error_t		grey;	/* when ic->greyscale set */
	lws_colour_error_t		colour; /* when ic->greyscale == 0 */
} lws_surface_error_t;

LWS_VISIBLE LWS_EXTERN void
lws_surface_set_px(const lws_surface_info_t *ic, uint8_t *line, int x,
		   const lws_display_colour_t *c);

/*
 * These give the palette entry chosen for c and leave in ectx the error to
 * diffuse to nearby pixels.  For an LWSSURF_565 surface, which has no
 * palette, what they give is the RGB565 pixel itself: for a grey, with the
 * same 5-bit level in red, green and blue, white being 0xffff.
 */

LWS_VISIBLE LWS_EXTERN lws_display_palette_idx_t
lws_display_palettize_grey(const lws_surface_info_t *ic,
			   const lws_display_colour_t *palette, size_t pdepth,
			   lws_display_colour_t c, lws_greyscale_error_t *ectx);

LWS_VISIBLE LWS_EXTERN lws_display_palette_idx_t
lws_display_palettize_col(const lws_surface_info_t *ic,
			  const lws_display_colour_t *palette, size_t pdepth,
			  lws_display_colour_t c, lws_colour_error_t *ectx);

/**
 * lws_display_565() - the RGB565 pixel for a colour
 *
 * \param c: the colour
 *
 * The pixel lws_display_palettize_col() gives for an LWSSURF_565 surface, the
 * gamma-corrected colour truncated to 565, without its error diffusion:
 * that doesn't change the pixel, so drivers for 565 surfaces needn't do it.
 */
LWS_VISIBLE LWS_EXTERN uint16_t
lws_display_565(lws_display_colour_t c);

/*
 * This is embedded in the actual display implementation object at the top,
 * so a pointer to this can be cast to a pointer to the implementation object
 * by any code that is specific to how it was implemented.
 *
 * Notice for the backlight / display intensity we contain pwm_ops... these can
 * be some other pwm_ops like existing gpio pwm ops, or handled in a customized
 * way like set oled contrast.  Either way, the pwm level is arrived at via a
 * full set of lws_led_sequences capable of generic lws transitions
 */

typedef struct lws_display {
	int (*init)(struct lws_display_state *lds);
	const lws_pwm_ops_t		*bl_pwm_ops;
	int (*contrast)(struct lws_display_state *lds, uint8_t contrast);
	int (*blit)(struct lws_display_state *lds, const uint8_t *src,
		    lws_box_t *box, lws_dll2_owner_t *ids);
	int (*power)(struct lws_display_state *lds, int state);
	int (*clear)(struct lws_display_state *lds);
	/**< NULL, or the next update is to start with the display cleared,
	 * eg, an EPD's flashing refresh, that takes away what updates of only
	 * the pixels that change leave behind.  For when what's shown is
	 * replaced, eg, by a different page.  Displays that do that with every
	 * update anyway don't need it */

	const lws_led_sequence_def_t	*bl_active;
	const lws_led_sequence_def_t	*bl_dim;
	const lws_led_sequence_def_t	*bl_transition;

	const char			*name;
	void				*variant;

	int				bl_index;

	lws_surface_info_t		ic;

	uint16_t			latency_wake_ms;
	/**< ms required after wake from sleep before display usable again...
	 * delay bringing up the backlight for this amount of time on wake.
	 * This is managed via a sul on the event loop, not blocking. */
	uint16_t			latency_update_ms;
	/**< nominal update latency in ms */
	uint8_t				bistable:1;
	/**< the display keeps showing what it was last updated with, with no
	 * power, eg, an EPD.  What was left on it at the end is visible for
	 * as long as it is stored, so it should be left white then */
	uint8_t				anim_hz;
	/**< 0, or the most times a second the display can usefully be
	 * updated, to show something animated on it, eg, a spinner.  0 means
	 * a display that isn't .bistable can be updated as often as it can be
	 * drawn, and one that is can't show animation at all, eg, an EPD
	 * taking seconds for each update, so nothing animated should be put
	 * on it.  See lws_display_anim_interval() */
	uint8_t				inset[4];
	/**< the px at the left, top, right and bottom edges of the surface
	 * that can't be seen, eg, under a bezel or the mask of a touch panel
	 * over it.  Things are laid out and drawn on the rest, the display
	 * state's .ic, and lws_display_blit() puts them where they belong on
	 * the surface.  It's what the state starts with, it can be changed
	 * there with lws_display_set_inset() */
} lws_display_t;

/*
 * This contains dynamic data related to display state
 */

enum lws_display_controller_state {
	LWSDISPS_OFF,
	LWSDISPS_AUTODIMMED,	  /* is in pre- blanking static dim mode */
	LWSDISPS_BECOMING_ACTIVE, /* waiting for wake latency before active */
	LWSDISPS_ACTIVE,	  /* is active */
	LWSDISPS_GOING_OFF	  /* dimming then off */
};

typedef struct lws_display_state {

	lws_sorted_usec_list_t		sul_autodim;

	char				current_url[96];

	const lws_display_t		*disp;
	struct lws_context		*ctx;

	void				*priv; /* subclass driver alloc'd priv */

	int				autodim_ms;
	int				off_ms;

	struct lws_led_state		*bl_lcs;

	lws_led_state_chs_t		chs;
	/* set of sequencer transition channels */

	enum lws_display_controller_state state;

	char				display_busy;

	lws_surface_info_t		ic;
	/**< the part of the display's surface that can be seen, inside its
	 * inset: what to lay things out and draw them on */
	uint8_t				*inset_line;
	/**< NULL, or a line of the whole surface, to blit a line drawn on
	 * .ic from, with what's at its sides white */
	uint8_t				inset[4];
	/**< the inset in use, see lws_display_t .inset */
	uint8_t				inset_stale;
	/**< LWS_DISPLAY_INSET_STALE_*: rows in the inset that may still
	 * show what was there before, eg, it was just made bigger, so they're
	 * made white by the next update reaching them */
	uint8_t				inset_due;
	/**< the inset rows below the update in progress are made white at its
	 * end */

} lws_display_state_t;

#define LWS_DISPLAY_INSET_STALE_TOP		(1 << 0)
#define LWS_DISPLAY_INSET_STALE_BOTTOM		(1 << 1)

/* Used for async display driver events, eg, EPD refresh completion */
typedef int (*lws_display_completion_t)(lws_display_state_t *lds, int a);

/**
 * lws_display_state_init() - initialize display states
 *
 * \param lds: the display state object
 * \param ctx: the lws context
 * \param autodim_ms: ms since last active report to dim display (<0 = never)
 * \param off_ms: ms since dim to turn display off (<0 = never)
 * \param bl_lcs: the led controller instance that has the backlight
 * \param disp: generic display object we belong to
 *
 * This initializes a display's state, and sets up the optional screen auto-dim
 * and blanking on inactive, and gradual brightness change timer.
 *
 *  - auto-dim then off: set autodim to some ms and off_ms to some ms
 *  - auto-dim only: set autodim to some ms and off_ms to -1
 *  - off-only: set autodim to some ms and off_ms to 0
 *  - neither: set both autodim and off_ms to -1
 */
LWS_VISIBLE LWS_EXTERN void
lws_display_state_init(lws_display_state_t *lds, struct lws_context *ctx,
		       int autodim_ms, int off_ms, struct lws_led_state *bl_lcs,
		       const lws_display_t *disp);

/**
 * lws_display_state_fini() - free what the display state allocated
 *
 * \param lds: the display state object
 *
 * The display driver's own allocations are freed by the driver.
 */
LWS_VISIBLE LWS_EXTERN void
lws_display_state_fini(lws_display_state_t *lds);

/**
 * lws_display_set_inset() - change which part of the surface can be seen
 *
 * \param lds: the display state object
 * \param inset: px hidden at the left, top, right and bottom edges
 *
 * Sets lds->ic to the part of the surface inside \p inset, for what is laid
 * out and drawn after it.  What is shown in the rows above and below it, if
 * they weren't in the inset before, is left as it is until the next update
 * reaching them, eg, one of all of what can be seen, which makes them white.
 * Returns 0, or nonzero if it would leave nothing to see, when nothing
 * changes.
 */
LWS_VISIBLE LWS_EXTERN int
lws_display_set_inset(lws_display_state_t *lds, const uint8_t inset[4]);

/**
 * lws_display_blit() - blit something drawn on the visible part of a display
 *
 * \param lds: the display state object
 * \param src: what the display's blit takes for \p box
 * \param box: where it is on lds->ic, what can be seen
 * \param ids: as for the display's blit
 *
 * Like the display's .blit, but for things laid out and drawn on lds->ic,
 * inside the display's inset.  Boxes are moved to where they are on the
 * surface, and widened to all of it, and the lines given are put in a line
 * of the whole surface with the inset at its sides white.  So the display's
 * blit is given what it always is, lines of its whole surface.
 *
 * If the inset changed, the first box starting at the top of lds->ic, and
 * the first ending at its bottom, are widened to the inset rows above or below
 * them, which are blitted white with them.
 */
LWS_VISIBLE LWS_EXTERN int
lws_display_blit(lws_display_state_t *lds, const uint8_t *src, lws_box_t *box,
		 lws_dll2_owner_t *ids);

/**
 * lws_display_visible_xy() - where a point on the surface is on lds->ic
 *
 * \param lds: the display state object
 * \param x: a surface x, eg, from a touch panel, changed to lds->ic's
 * \param y: a surface y, changed to lds->ic's
 *
 * Returns 0, or nonzero if it's in the inset, outside what can be seen.
 */
LWS_VISIBLE LWS_EXTERN int
lws_display_visible_xy(const lws_display_state_t *lds, int *x, int *y);

/**
 * lws_display_state_set_brightness() - gradually change the brightness
 *
 * \param lds: the display state we are changing
 * \param pwmseq: the sequence definition to transition the brightness along
 *
 * Adjusts the brightness gradually along the sequence at 20Hz
 */
LWS_VISIBLE LWS_EXTERN void
lws_display_state_set_brightness(lws_display_state_t *lds,
				 const lws_led_sequence_def_t *pwmseq);

/*
 * lws_display_state_active() - inform the system the display is active
 *
 * \param lds: the display state we are marking as active
 *
 * Resets the auto-dim and auto-off timers and makes sure the display is on and
 * at the active brightness level
 */
LWS_VISIBLE LWS_EXTERN void
lws_display_state_active(lws_display_state_t *lds);

/**
 * lws_display_anim_interval() - how often to update a display to animate it
 *
 * \param disp: the display
 * \param want: how often the caller would like to update it, in us
 *
 * Returns how often, in us, something animated on the display, eg, a spinner,
 * should be moved on: \p want, or longer if the display can't usefully be
 * updated that often, see .anim_hz.  Returns 0 if the display can't show
 * animation at all, when nothing animated should be shown on it.
 */
LWS_VISIBLE LWS_EXTERN lws_usec_t
lws_display_anim_interval(const lws_display_t *disp, lws_usec_t want);

/*
 * lws_display_state_off() - turns off the related display
 *
 * \param lds: the display state we are turning off
 *
 * Turns the display to least power mode or completely off if possible.
 * Disables the timers related to dimming and blanking.
 */
LWS_VISIBLE LWS_EXTERN void
lws_display_state_off(lws_display_state_t *lds);

#endif
