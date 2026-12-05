/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2025 Andy Green <andy@warmcat.com>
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
#include "private-lib-tls.h"

#ifndef BCRYPT_AUTH_MODE_INFO_BLOCK_LENGTH
#define BCRYPT_AUTH_MODE_INFO_BLOCK_LENGTH L"AuthModeInfoBlockLength"
#endif

#ifndef MS_PRIMITIVE_PROVIDER
#define MS_PRIMITIVE_PROVIDER L"Microsoft Primitive Provider"
#endif

int
lws_genaes_create(struct lws_genaes_ctx *ctx, enum enum_aes_operation op,
		  enum enum_aes_modes mode, struct lws_gencrypto_keyelem *el,
		  enum enum_aes_padding padding, void *engine)
{
	NTSTATUS status;
	LPCWSTR algId = NULL;

	ctx->mode = mode;
	ctx->op = op;
	ctx->k = el;
	ctx->underway = 0;
	ctx->u.hKey = NULL;
	ctx->u.hAlg = NULL;
	if (lws_genaes_create_common(ctx, mode, padding))
		return -1;

	ctx->u.pbMacContext = NULL;
	ctx->u.cbMacContext = 0;
	ctx->u.pbNonce = NULL;
	ctx->u.cbNonce = 0;
	ctx->u.pbTag = NULL;
	ctx->u.cbTag = 0;
	ctx->u.pbAuthData = NULL;
	ctx->u.cbAuthData = 0;

	memset(ctx->u.iv, 0, sizeof(ctx->u.iv));

	/* Note: CNG AES supports CBC, ECB, CFB, GMAC (GCM) etc. */
	algId = BCRYPT_AES_ALGORITHM;

	status = BCryptOpenAlgorithmProvider(&ctx->u.hAlg, algId, MS_PRIMITIVE_PROVIDER, 0);
	if (!BCRYPT_SUCCESS(status))
		return -1;

	LPCWSTR chainMode = NULL;
	switch(mode) {
		case LWS_GAESM_CBC: chainMode = BCRYPT_CHAIN_MODE_CBC; break;
		case LWS_GAESM_ECB: chainMode = BCRYPT_CHAIN_MODE_ECB; break;
		case LWS_GAESM_CFB8: chainMode = BCRYPT_CHAIN_MODE_CFB; break;
		case LWS_GAESM_GCM: chainMode = BCRYPT_CHAIN_MODE_GCM; break;
		default:
			BCryptCloseAlgorithmProvider(ctx->u.hAlg, 0);
			return -1;
	}

	status = BCryptSetProperty(ctx->u.hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)chainMode, (ULONG)(wcslen(chainMode) + 1) * sizeof(WCHAR), 0);
	if (!BCRYPT_SUCCESS(status)) {
		BCryptCloseAlgorithmProvider(ctx->u.hAlg, 0);
		return -1;
	}

	status = BCryptGenerateSymmetricKey(ctx->u.hAlg, &ctx->u.hKey, NULL, 0, (PUCHAR)el->buf, (ULONG)el->len, 0);
	if (!BCRYPT_SUCCESS(status)) {
		BCryptCloseAlgorithmProvider(ctx->u.hAlg, 0);
		return -1;
	}

	return 0;
}

int
lws_genaes_cbc_blocks(struct lws_genaes_ctx *ctx, const uint8_t *in,
		      size_t len, uint8_t *out)
{
	NTSTATUS status;
	ULONG result_len = 0;

	/*
	 * CNG updates the iv buffer with the chaining value, so keeping it in
	 * the ctx carries the chain on between calls.  It starts from the iv
	 * lws_genaes_cbc_crypt() left in ctx->tag.
	 */

	if (!ctx->underway) {
		memcpy(ctx->u.iv, ctx->tag, sizeof(ctx->u.iv));
		ctx->underway = 1;
	}

	if (ctx->op == LWS_GAESO_ENC)
		status = BCryptEncrypt(ctx->u.hKey, (PUCHAR)in, (ULONG)len, NULL,
				       ctx->u.iv, sizeof(ctx->u.iv), (PUCHAR)out,
				       (ULONG)len, &result_len, 0);
	else
		status = BCryptDecrypt(ctx->u.hKey, (PUCHAR)in, (ULONG)len, NULL,
				       ctx->u.iv, sizeof(ctx->u.iv), (PUCHAR)out,
				       (ULONG)len, &result_len, 0);

	if (!BCRYPT_SUCCESS(status) || result_len != (ULONG)len)
		return -1;

	return 0;
}

int
lws_genaes_destroy(struct lws_genaes_ctx *ctx, unsigned char *tag, size_t tlen)
{
	int n = 0;

	/* this may still need the key, for a padded encrypt's final block */
	if (ctx->mode == LWS_GAESM_CBC && ctx->u.hKey)
		n = lws_genaes_cbc_destroy(ctx, tag, tlen);

	if (ctx->mode == LWS_GAESM_GCM && ctx->underway && ctx->u.pbMacContext) {
		BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO *authInfo =
			(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO *)ctx->u.pbMacContext;

		if (ctx->underway == 1) {
			uint8_t dummy[128];
			ULONG result_len = 0;
			NTSTATUS status;

			/*
			 * There was no payload call, eg, GMAC: this is where
			 * the tag is made, or on decrypt, checked against the
			 * one the peer sent, given with the first call.  So
			 * a failure here is a failed authentication.  The tag
			 * argument is only an output, as on the other backends:
			 * it must not replace the peer's tag being checked.
			 */
			authInfo->dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

			if (ctx->op == LWS_GAESO_ENC)
				status = BCryptEncrypt(ctx->u.hKey, NULL, 0,
						authInfo, authInfo->pbMacContext,
						authInfo->cbMacContext, dummy,
						sizeof(dummy), &result_len, 0);
			else
				status = BCryptDecrypt(ctx->u.hKey, NULL, 0,
						authInfo, authInfo->pbMacContext,
						authInfo->cbMacContext, dummy,
						sizeof(dummy), &result_len, 0);
			if (!BCRYPT_SUCCESS(status)) {
				lwsl_info("%s: GCM final failed: 0x%x\n",
					  __func__, (unsigned int)status);
				n = -1;
			}
		}

		/* For encryption, copy the generated tag to the user buffer */
		if (!n && ctx->op == LWS_GAESO_ENC && tag && tlen &&
		    tlen <= ctx->u.cbTag) {
			memcpy(tag, ctx->u.pbTag, tlen);
		}
	}

	/* none of this should be readable in the freed heap afterwards */

	if (ctx->u.pbMacContext) {
		lws_explicit_bzero(ctx->u.pbMacContext, ctx->u.cbMacContext);
		lws_free(ctx->u.pbMacContext);
	}
	if (ctx->u.pbNonce) {
		lws_explicit_bzero(ctx->u.pbNonce, ctx->u.cbNonce);
		lws_free(ctx->u.pbNonce);
	}
	if (ctx->u.pbAuthData) {
		lws_explicit_bzero(ctx->u.pbAuthData, ctx->u.cbAuthData);
		lws_free(ctx->u.pbAuthData);
	}
	if (ctx->u.pbTag) {
		lws_explicit_bzero(ctx->u.pbTag, ctx->u.cbTag);
		lws_free(ctx->u.pbTag);
	}

	if (ctx->u.hKey)
		BCryptDestroyKey(ctx->u.hKey);
	if (ctx->u.hAlg)
		BCryptCloseAlgorithmProvider(ctx->u.hAlg, 0);

	return n;
}

int
lws_genaes_crypt(struct lws_genaes_ctx *ctx, const uint8_t *in, size_t len,
		 uint8_t *out,
		 uint8_t *iv_or_nonce_ctr_or_data_unit_16,
		 uint8_t *stream_block_16,
		 size_t *nc_or_iv_off, int taglen)
{
	NTSTATUS status;
	ULONG result_len = 0;

	if (ctx->mode == LWS_GAESM_CBC)
		/* padding and chaining are common to all backends */
		return lws_genaes_cbc_crypt(ctx, in, len, out,
					    iv_or_nonce_ctr_or_data_unit_16,
					    nc_or_iv_off);

	if (ctx->mode == LWS_GAESM_GCM) {
		BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO *authInfo;

		if (!ctx->underway) {
			/*
			 * On decrypt, stream_block_16 is the tag the peer
			 * sent, that the decrypt verifies against: it can't be
			 * missing.  On encrypt the tag comes out of
			 * lws_genaes_destroy() and it may be NULL (see
			 * lws-genaes.h)
			 */
			if (ctx->op == LWS_GAESO_DEC && !stream_block_16) {
				lwsl_err("%s: GCM decrypt needs the tag\n",
					 __func__);
				return -1;
			}

			/* First call: Initialize context and process AAD */
			ctx->underway = 1;

			/* Determine MacContext size */
			ULONG ctxSize = 0, resLen = 0;
			NTSTATUS st = BCryptGetProperty(ctx->u.hAlg, BCRYPT_AUTH_MODE_INFO_BLOCK_LENGTH,
							(PUCHAR)&ctxSize, sizeof(ctxSize), &resLen, 0);
			if (BCRYPT_SUCCESS(st)) {
				ctx->u.cbMacContext = ctxSize;
			} else {
				ctx->u.cbMacContext = 2048; /* Fallback if query fails */
			}

			/*
			 * Allocate PERSISTENT buffer for authInfo + MacContext.
			 * We store this in ctx->u.pbMacContext so it survives until destroy.
			 */
			size_t allocSize = sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO) + ctx->u.cbMacContext;
			ctx->u.pbMacContext = lws_malloc(allocSize, "genaes auth info + mac ctx");
			if (!ctx->u.pbMacContext) {
				return -1;
			}
			/* Zero the whole buffer */
			memset(ctx->u.pbMacContext, 0, allocSize);

			/* Point authInfo to the start of the buffer */
			authInfo = (BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO *)ctx->u.pbMacContext;
			BCRYPT_INIT_AUTH_MODE_INFO(*authInfo);

			/* Point pbMacContext to the space after authInfo */
			authInfo->pbMacContext = (PUCHAR)ctx->u.pbMacContext + sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO);
			authInfo->cbMacContext = (ULONG)ctx->u.cbMacContext;

			/* Store Nonce/IV */
			PUCHAR iv = (PUCHAR)iv_or_nonce_ctr_or_data_unit_16;

			/* Determine Nonce Size */
			if (nc_or_iv_off)
				ctx->u.cbNonce = *nc_or_iv_off;
			else
				ctx->u.cbNonce = 12; /* Default GCM nonce size */

			/* Allocate Nonce Buffer */
			ctx->u.pbNonce = lws_malloc(ctx->u.cbNonce, "genaes nonce");
			if (!ctx->u.pbNonce) {
				/* pbMacContext freed in destroy */
				return -1;
			}

			/* Initialize Nonce */
			if (iv)
				memcpy(ctx->u.pbNonce, iv, ctx->u.cbNonce);
			else
				memset(ctx->u.pbNonce, 0, ctx->u.cbNonce);

			/*
			 * Setup Internal Tag Buffer.  A GCM tag is at most 16
			 * bytes and lws will not accept a truncation below 4;
			 * bound the caller's per-call length the same way the
			 * other backends do (C-362) rather than sizing an
			 * allocation from it unchecked.
			 */
			int tlen = (taglen > 0) ? taglen : 16; /* Default to 16 if unknown */

			if (tlen < 4 || tlen > 16) {
				lwsl_err("%s: bad taglen %d\n", __func__,
					 taglen);

				return -1;
			}

			ctx->u.cbTag = tlen;
			ctx->u.pbTag = lws_malloc(ctx->u.cbTag, "genaes tag");
			if (!ctx->u.pbTag) {
				return -1;
			}
			memset(ctx->u.pbTag, 0, ctx->u.cbTag);

			/* If decrypting and tag provided via stream_block (lws convention), copy it now */
			if (ctx->op == LWS_GAESO_DEC && stream_block_16) {
				memcpy(ctx->u.pbTag, stream_block_16, ctx->u.cbTag);
			}

			/* Setup AuthInfo for Initial state - Persisted */
			authInfo->pbNonce = ctx->u.pbNonce;
			authInfo->cbNonce = (ULONG)ctx->u.cbNonce;

			authInfo->pbTag = ctx->u.pbTag;
			authInfo->cbTag = (ULONG)ctx->u.cbTag;

			authInfo->dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

			/* Process AAD if present */
			if (in && len) {
                               /* Allocate and copy auth data for alignment and persist it across chained calls */
                               if (ctx->u.pbAuthData) {
                                       lws_free(ctx->u.pbAuthData);
                               }
                               ctx->u.pbAuthData = lws_malloc(len, "genaes aad");
                               if (!ctx->u.pbAuthData) {
					return -1;
				}
                               memcpy(ctx->u.pbAuthData, in, len);

                               authInfo->pbAuthData = (PUCHAR)ctx->u.pbAuthData;
				authInfo->cbAuthData = (ULONG)len;

				if (ctx->op == LWS_GAESO_ENC)
					status = BCryptEncrypt(ctx->u.hKey, NULL, 0, authInfo,
							       authInfo->pbMacContext, authInfo->cbMacContext, NULL, 0, &result_len, 0);
				else
					status = BCryptDecrypt(ctx->u.hKey, NULL, 0, authInfo,
							       authInfo->pbMacContext, authInfo->cbMacContext, NULL, 0, &result_len, 0);

				if (!BCRYPT_SUCCESS(status)) {
					lwsl_err("lws_genaes_crypt: GCM AAD failed: 0x%x\n",
						 status);
					return -1;
				}
			}

			return 0;
		}

		/* Subsequent calls: Process Payload */

		/* Retrieve persisted authInfo */
		authInfo = (BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO *)ctx->u.pbMacContext;

		/* The payload cannot be chained in BCrypt. So this MUST be the final data call. */
		authInfo->dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

		ctx->underway = 2; /* Mark as finalized */

		/* Reset AAD pointers for payload call */
		authInfo->pbAuthData = NULL;
		authInfo->cbAuthData = 0;

		/*
		 * The persisted authInfo structure retains the pointer to the nonce,
		 * which is required by CNG for the lifetime of the operation when using
		 * a reused structure.
		 */

		{
			uint8_t *in_aligned, *out_aligned;

			/* Allocate aligned buffers */
			in_aligned = lws_malloc(len, "genaes in aligned");
			if (!in_aligned) {
				return -1;
			}
			memcpy(in_aligned, in, len);

			out_aligned = lws_malloc(len, "genaes out aligned");
			if (!out_aligned) {
				lws_free(in_aligned);
				return -1;
			}

                       if (ctx->op == LWS_GAESO_ENC) {
				status = BCryptEncrypt(ctx->u.hKey, (PUCHAR)in_aligned, (ULONG)len,
						       authInfo, authInfo->pbMacContext, authInfo->cbMacContext, (PUCHAR)out_aligned,
						       (ULONG)len, &result_len, 0);
                       } else {
                               if (stream_block_16 && taglen > 0 && (size_t)taglen <= ctx->u.cbTag)
                                       memcpy(ctx->u.pbTag, stream_block_16, (size_t)taglen);
				status = BCryptDecrypt(ctx->u.hKey, (PUCHAR)in_aligned, (ULONG)len,
						       authInfo, authInfo->pbMacContext, authInfo->cbMacContext, (PUCHAR)out_aligned,
						       (ULONG)len, &result_len, 0);
                       }

			if (BCRYPT_SUCCESS(status))
				memcpy(out, out_aligned, len);

			lws_free(in_aligned);
			lws_free(out_aligned);
		}

		return BCRYPT_SUCCESS(status) ? 0 : -1;
	} else {
		/* ECB, CFB8 */
		PUCHAR iv_in = (PUCHAR)iv_or_nonce_ctr_or_data_unit_16;
		PUCHAR iv_use = NULL;
		ULONG iv_len = 0;

		if (iv_in && ctx->mode != LWS_GAESM_ECB) {
			if (!ctx->underway) {
				memcpy(ctx->u.iv, iv_in, 16);
				ctx->underway = 1;
			}
			iv_use = ctx->u.iv;
			iv_len = 16;
		}

		if (ctx->op == LWS_GAESO_ENC)
			status = BCryptEncrypt(ctx->u.hKey, (PUCHAR)in, (ULONG)len, NULL,
					       iv_use, iv_len, (PUCHAR)out, (ULONG)len, &result_len, 0);
		else
			status = BCryptDecrypt(ctx->u.hKey, (PUCHAR)in, (ULONG)len, NULL,
					       iv_use, iv_len, (PUCHAR)out, (ULONG)len, &result_len, 0);
	}

	return BCRYPT_SUCCESS(status) ? 0 : -1;
}
