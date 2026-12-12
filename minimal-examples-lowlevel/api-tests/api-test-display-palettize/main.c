/*
 * lws-api-test-display-palettize
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Tests the error lws_display_palettize_grey() and lws_display_palettize_col()
 * leave to be diffused: it is what was wanted, less what the pixel chosen
 * shows.  It checks
 *
 *  - on an LWSSURF_565 surface, a grey gives an RGB565 pixel with the same
 *    5-bit level in red, green and blue, and leaves under one step of that
 *    as error, the same as the red of that grey as a colour does
 *
 *  - error coming in is added to what is left, without changing the pixel
 *
 *  - on a palette surface, a grey that is a palette entry leaves no error,
 *    and what is left for any other is under half the gap between entries
 */

#include <libwebsockets.h>

static int fail;

#define check(_c, ...) do { if (!(_c)) { \
		lwsl_err("%s:%d: %s\n", __func__, __LINE__, #_c); \
		lwsl_err(__VA_ARGS__); fail = 1; } } while (0)

static const lws_display_colour_t greys[] = {
	LWSDC_RGBA(0, 0, 0, 255),	LWSDC_RGBA(85, 85, 85, 255),
	LWSDC_RGBA(170, 170, 170, 255),	LWSDC_RGBA(255, 255, 255, 255),
};

static void
test_565(void)
{
	lws_display_palette_idx_t px = 0, px1, col;
	lws_greyscale_error_t ge, ge1;
	lws_surface_info_t ic;
	lws_colour_error_t ce;
	int c, g, last = -1;

	memset(&ic, 0, sizeof(ic));
	ic.type = LWSSURF_565;
	ic.greyscale = 1;

	for (c = 0; c < 256; c++) {
		lws_display_colour_t dc = LWSDC_RGBA(c, c, c, 255);
		int shown;

		ge.rgb[0] = 0;
		px = lws_display_palettize_grey(&ic, NULL, 0, dc, &ge);

		/* red, green and blue of the pixel are the same level */

		g = px >> 11;
		check(px == ((g << 11) | (((g << 1) | (g >> 4)) << 5) | g),
		      "grey %d: pixel 0x%04x\n", c, (unsigned int)px);
		check(ge.rgb[0] >= 0 && ge.rgb[0] < 8, "grey %d: error %d\n",
		      c, (int)ge.rgb[0]);

		/* what was wanted gets brighter with the grey */

		shown = (g << 3) + ge.rgb[0];
		check(shown >= last, "grey %d: wanted %d after %d\n", c,
		      shown, last);
		last = shown;

		/* the red of the same grey as a colour is the same */

		memset(&ce, 0, sizeof(ce));
		col = lws_display_palettize_col(&ic, NULL, 0, dc, &ce);
		check((col >> 11) == g, "grey %d: red %d, colour's %d\n",
		      c, g, (int)(col >> 11));
		check(ce.rgb[0] == ge.rgb[0], "grey %d: error %d, colour's %d\n",
		      c, (int)ge.rgb[0], (int)ce.rgb[0]);

		/* error coming in is added, the pixel is the same */

		if (shown + 5 > 255)
			continue;

		ge1.rgb[0] = 5;
		px1 = lws_display_palettize_grey(&ic, NULL, 0, dc, &ge1);
		check(px1 == px, "grey %d: pixel 0x%04x with error in, "
		      "0x%04x without\n", c, (unsigned int)px1,
		      (unsigned int)px);
		check(ge1.rgb[0] == ge.rgb[0] + 5, "grey %d: error %d + 5 "
		      "gave %d\n", c, (int)ge.rgb[0], (int)ge1.rgb[0]);
	}

	check(last == 255, "white wanted %d\n", last);
	check(px == 0xffff, "white is 0x%04x\n", (unsigned int)px);
}

static void
test_palette(void)
{
	lws_display_palette_idx_t g;
	lws_greyscale_error_t ge;
	lws_surface_info_t ic;
	int c;

	memset(&ic, 0, sizeof(ic));
	ic.type = LWSSURF_PALETTE;
	ic.greyscale = 1;
	ic.palette = greys;
	ic.palette_depth = LWS_ARRAY_SIZE(greys);

	for (c = 0; c < 256; c++) {
		ge.rgb[0] = 0;
		g = lws_display_palettize_grey(&ic, ic.palette,
					       ic.palette_depth,
					       LWSDC_RGBA(c, c, c, 255), &ge);
		check(g < LWS_ARRAY_SIZE(greys), "grey %d: entry %d\n", c,
		      (int)g);
		check(ge.rgb[0] >= -43 && ge.rgb[0] <= 43,
		      "grey %d: error %d\n", c, (int)ge.rgb[0]);
	}

	ge.rgb[0] = 0;
	g = lws_display_palettize_grey(&ic, ic.palette, ic.palette_depth,
				       greys[0], &ge);
	check(!g && !ge.rgb[0], "black: entry %d, error %d\n", (int)g,
	      (int)ge.rgb[0]);

	ge.rgb[0] = 0;
	g = lws_display_palettize_grey(&ic, ic.palette, ic.palette_depth,
				       greys[3], &ge);
	check(g == 3 && !ge.rgb[0], "white: entry %d, error %d\n", (int)g,
	      (int)ge.rgb[0]);
}

int
main(int argc, const char **argv)
{
	(void)argc;
	(void)argv;

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN, NULL);
	lwsl_user("LWS API Test - display palettize\n");

	test_565();
	test_palette();

	lwsl_user("Completed: %s\n", fail ? "FAIL" : "PASS");

	return fail;
}
