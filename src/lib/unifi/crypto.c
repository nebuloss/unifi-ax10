/* unifi/crypto.c - crypto + zlib primitives used by the inform protocol.
 *
 * AES-128 (CBC + GCM) and MD5 come from a vendored, constant-time subset of
 * BearSSL (src/lib/unifi/bearssl/, upstream and unmodified, MIT). zlib stays
 * the one external library, declared in zlib_min.h so no dev headers are needed
 * when cross-building. UniFi's 16-byte GCM IV needs no special-casing: it is
 * just the general-GCM case, which BearSSL handles by GHASHing any IV length. */
#include "unifi/crypto.h"
#include "zlib_min.h"
#include "bearssl.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void unifi_md5(const void *data, size_t n, uint8_t out[16])
{
	br_md5_context c;
	br_md5_init(&c);
	br_md5_update(&c, data, n);
	br_md5_out(&c, out);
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
	FILE *f = fopen("/dev/urandom", "rb");
	if (!f)
		return -1;
	size_t r = fread(buf, 1, n, f);
	fclose(f);
	return r == n ? 0 : -1;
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
	size_t pad = 16 - (n % 16);          /* PKCS#7: 1..16 (a full block if aligned) */
	size_t total = n + pad;
	uint8_t *ct = malloc(total);
	if (!ct)
		return -1;
	memcpy(ct, in, n);
	memset(ct + n, (uint8_t)pad, pad);

	br_aes_ct_cbcenc_keys ek;
	br_aes_ct_cbcenc_init(&ek, key, UNIFI_KEY_LEN);
	uint8_t ivc[16];
	memcpy(ivc, iv, 16);
	br_aes_ct_cbcenc_run(&ek, ivc, ct, total);
	*out = ct;
	return (long)total;
}

long unifi_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *in, size_t n, uint8_t **out)
{
	if (n == 0 || n % 16)
		return -1;
	uint8_t *pt = malloc(n);
	if (!pt)
		return -1;
	memcpy(pt, in, n);

	br_aes_ct_cbcdec_keys dk;
	br_aes_ct_cbcdec_init(&dk, key, UNIFI_KEY_LEN);
	uint8_t ivc[16];
	memcpy(ivc, iv, 16);
	br_aes_ct_cbcdec_run(&dk, ivc, pt, n);

	uint8_t pad = pt[n - 1];               /* strip + validate PKCS#7 */
	if (pad == 0 || pad > 16 || (size_t)pad > n) {
		free(pt);
		return -1;
	}
	for (size_t i = 0; i < pad; i++)
		if (pt[n - 1 - i] != pad) {
			free(pt);
			return -1;
		}
	*out = pt;
	return (long)(n - pad);
}

long unifi_aes128_gcm_encrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *aad, size_t aad_n,
                              const uint8_t *in, size_t n,
                              uint8_t tag[16], uint8_t **out)
{
	uint8_t *ct = malloc(n ? n : 1);
	if (!ct)
		return -1;
	memcpy(ct, in, n);

	br_aes_ct_ctr_keys bc;
	br_aes_ct_ctr_init(&bc, key, UNIFI_KEY_LEN);
	br_gcm_context gc;
	br_gcm_init(&gc, &bc.vtable, &br_ghash_ctmul);
	br_gcm_reset(&gc, iv, UNIFI_IV_LEN);
	if (aad && aad_n)
		br_gcm_aad_inject(&gc, aad, aad_n);
	br_gcm_flip(&gc);
	br_gcm_run(&gc, 1, ct, n);
	br_gcm_get_tag(&gc, tag);
	*out = ct;
	return (long)n;
}

long unifi_aes128_gcm_decrypt(const uint8_t key[16], const uint8_t iv[16],
                              const uint8_t *aad, size_t aad_n,
                              const uint8_t *in, size_t n,
                              const uint8_t tag[16], uint8_t **out)
{
	uint8_t *pt = malloc(n ? n : 1);
	if (!pt)
		return -1;
	memcpy(pt, in, n);

	br_aes_ct_ctr_keys bc;
	br_aes_ct_ctr_init(&bc, key, UNIFI_KEY_LEN);
	br_gcm_context gc;
	br_gcm_init(&gc, &bc.vtable, &br_ghash_ctmul);
	br_gcm_reset(&gc, iv, UNIFI_IV_LEN);
	if (aad && aad_n)
		br_gcm_aad_inject(&gc, aad, aad_n);
	br_gcm_flip(&gc);
	br_gcm_run(&gc, 0, pt, n);
	if (!br_gcm_check_tag(&gc, tag)) {     /* constant-time compare */
		free(pt);
		return -1;
	}
	*out = pt;
	return (long)n;
}
