/*
 * lws-api-test-sansio: quic over the datagram edge
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

/*
 * The quic cases, recorded to record_dir or checked against check_dir as
 * quic transcripts (transcripts/README.md).  Returns nonzero on failure.
 */
int
quic_half(const char *record_dir, const char *check_dir);
