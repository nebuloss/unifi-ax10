#include "unifi/crypto.h"
#include "openssl_min.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void unifi_md5(const void *data, size_t n, uint8_t out[16])
{
	MD5((const unsigned char *)data, n, out);
}

void unifi_default_key(uint8_t out[UNIFI_KEY_LEN])
{
	unifi_md5("ubnt", 4, out);
}

int unifi_key_from_hex(const char *hex, uint8_t out[UNIFI_KEY_LEN])
{
	size_t n = strlen(hex);
	while (n && (hex[n - 1] == '\n' || hex[n - 1] == '\r' || hex[n - 1] == ' '))
		n--;
	if (n != 32)
		return -1;
	for (int i = 0; i < 16; i++) {
		unsigned v;
		if (sscanf(hex + 2 * i, "%2x", &v) != 1)
			return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

int unifi_random(void *buf, size_t n)
{
	return RAND_bytes((unsigned char *)buf, (int)n) == 1 ? 0 : -1;
}

long unifi_zlib_compress(const uint8_t *src, size_t slen, uint8_t **out)
{
	unsigned long bound = compressBound((unsigned long)slen);
	uint8_t *dst = malloc(bound ? bound : 1);
	if (!dst)
		return -1;
	unsigned long dlen = bound;
	if (compress2(dst, &dlen, src, (unsigned long)slen, 6) != Z_OK) {
		free(dst);
		return -1;
	}
	*out = dst;
	return (long)dlen;
}

long unifi_zlib_decompress(const uint8_t *src, size_t slen, uint8_t **out)
{
	unsigned long cap = (unsigned long)slen * 8 + 4096;
	for (;;) {
		uint8_t *dst = malloc(cap);
		if (!dst)
			return -1;
		unsigned long dlen = cap;
		int rc = uncompress(dst, &dlen, src, (unsigned long)slen);
		if (rc == Z_OK) {
			*out = dst;
			return (long)dlen;
		}
		free(dst);
		if (rc == Z_BUF_ERROR && cap < 8u * 1024 * 1024) {
			cap *= 2;
			continue;
		}
		return -1;
	}
}

long unifi_aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *in, size_t n, uint8_t **out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -1;
	uint8_t *ct = malloc(n + 16);
	long r = -1;
	int ol = 0, fl = 0;
	if (ct && EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) == 1) {
		EVP_CIPHER_CTX_set_padding(ctx, 1);  /* PKCS7 */
		if (EVP_EncryptUpdate(ctx, ct, &ol, in, (int)n) == 1 &&
		    EVP_EncryptFinal_ex(ctx, ct + ol, &fl) == 1)
			r = ol + fl;
	}
	EVP_CIPHER_CTX_free(ctx);
	if (r < 0) {
		free(ct);
		return -1;
	}
	*out = ct;
	return r;
}

long unifi_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *in, size_t n, uint8_t **out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -1;
	uint8_t *pt = malloc(n + 16);
	long r = -1;
	int ol = 0, fl = 0;
	if (pt && EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) == 1) {
		EVP_CIPHER_CTX_set_padding(ctx, 1);
		if (EVP_DecryptUpdate(ctx, pt, &ol, in, (int)n) == 1 &&
		    EVP_DecryptFinal_ex(ctx, pt + ol, &fl) == 1)
			r = ol + fl;
	}
	EVP_CIPHER_CTX_free(ctx);
	if (r < 0) {
		free(pt);
		return -1;
	}
	*out = pt;
	return r;
}

long unifi_aes128_gcm_encrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *aad, size_t aad_n,
                              const uint8_t *in, size_t n,
                              uint8_t tag[16], uint8_t **out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -1;
	uint8_t *ct = malloc(n + 16);
	long r = -1;
	int ol = 0, fl = 0, tmp = 0;
	if (ct && EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1) {
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, UNIFI_IV_LEN, NULL);
		if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1) {
			if (aad && aad_n)
				EVP_EncryptUpdate(ctx, NULL, &tmp, aad, (int)aad_n);
			if (EVP_EncryptUpdate(ctx, ct, &ol, in, (int)n) == 1 &&
			    EVP_EncryptFinal_ex(ctx, ct + ol, &fl) == 1 &&
			    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, UNIFI_TAG_LEN, tag) == 1)
				r = ol + fl;
		}
	}
	EVP_CIPHER_CTX_free(ctx);
	if (r < 0) {
		free(ct);
		return -1;
	}
	*out = ct;
	return r;
}

long unifi_aes128_gcm_decrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *aad, size_t aad_n,
                              const uint8_t *in, size_t n,
                              const uint8_t tag[16], uint8_t **out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -1;
	uint8_t *pt = malloc(n + 16);
	long r = -1;
	int ol = 0, fl = 0, tmp = 0;
	if (pt && EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1) {
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, UNIFI_IV_LEN, NULL);
		if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1) {
			if (aad && aad_n)
				EVP_DecryptUpdate(ctx, NULL, &tmp, aad, (int)aad_n);
			if (EVP_DecryptUpdate(ctx, pt, &ol, in, (int)n) == 1) {
				EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, UNIFI_TAG_LEN, (void *)tag);
				if (EVP_DecryptFinal_ex(ctx, pt + ol, &fl) == 1)
					r = ol + fl;
			}
		}
	}
	EVP_CIPHER_CTX_free(ctx);
	if (r < 0) {
		free(pt);
		return -1;
	}
	*out = pt;
	return r;
}
