# lws api test display palettize

Tests the error `lws_display_palettize_grey()` and
`lws_display_palettize_col()` leave to be diffused to nearby pixels: what
was wanted, less what the pixel chosen shows.

It checks

 - on an `LWSSURF_565` surface, a grey gives an RGB565 pixel with the same
   5-bit level in red, green and blue, and leaves less than one step of that
   as error, the same as the red of that grey as a colour

 - error coming in is added to what is left, without changing the pixel

 - on a palette surface, a grey that is a palette entry leaves no error, and
   any other leaves under half the gap between entries

## build

```
 $ cmake .. -DLWS_WITH_DRIVERS=1 -DLWS_WITH_MINIMAL_EXAMPLES=1 && make
```

## usage

```
 $ ./bin/lws-api-test-display-palettize
[2026/12/10 06:10:00:0000] U: LWS API Test - display palettize
[2026/12/10 06:10:00:0001] U: Completed: PASS
```
