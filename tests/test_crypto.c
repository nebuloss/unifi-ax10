#include "unifi/crypto.h"
#include "test_util.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* compare n bytes against a hex string (for known-answer vectors) */
static int hexeq(const uint8_t *b, size_t n, const char *hex)
{
	if (strlen(hex) != 2 * n)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(hex + 2 * i, "%2x", &v) != 1 || b[i] != (uint8_t)v)
			return 0;
	}
	return 1;
}

int main(void)
{
	/* default key is deterministic */
	uint8_t k1[16], k2[16];
	unifi_default_key(k1);
	unifi_default_key(k2);
	CHECK(memcmp(k1, k2, 16) == 0);

	/* key from hex */
	uint8_t key[16];
	CHECK(unifi_key_from_hex("000102030405060708090a0b0c0d0e0f", key) == 0);
	for (int i = 0; i < 16; i++)
		CHECK(key[i] == i);
	CHECK(unifi_key_from_hex("tooshort", key) == -1);

	/* zlib round-trip */
	const char *msg = "config config config data data data unifi unifi unifi aaaa";
	uint8_t *c = NULL, *d = NULL;
	long cl = unifi_zlib_compress((const uint8_t *)msg, strlen(msg), &c);
	CHECK(cl > 0);
	long dl = unifi_zlib_decompress(c, (size_t)cl, &d);
	CHECK(dl == (long)strlen(msg));
	CHECK(memcmp(d, msg, (size_t)dl) == 0);
	free(c);
	free(d);

	uint8_t iv[16];
	for (int i = 0; i < 16; i++)
		iv[i] = (uint8_t)(16 - i);
	const char *pt = "the quick brown fox jumps over 123";

	/* AES-128-CBC round-trip (PKCS7-padded to a block multiple) */
	uint8_t *ct = NULL, *rt = NULL;
	long ctl = unifi_aes128_cbc_encrypt(key, iv, (const uint8_t *)pt, strlen(pt), &ct);
	CHECK(ctl > 0 && ctl % 16 == 0);
	long rtl = unifi_aes128_cbc_decrypt(key, iv, ct, (size_t)ctl, &rt);
	CHECK(rtl == (long)strlen(pt));
	CHECK(memcmp(rt, pt, (size_t)rtl) == 0);
	free(ct);
	free(rt);

	/* AES-128-GCM round-trip with AAD */
	uint8_t aad[40];
	for (int i = 0; i < 40; i++)
		aad[i] = (uint8_t)i;
	uint8_t tag[16];
	uint8_t *gct = NULL, *grt = NULL;
	long gl = unifi_aes128_gcm_encrypt(key, iv, aad, 40, (const uint8_t *)pt, strlen(pt), tag, &gct);
	CHECK(gl == (long)strlen(pt));
	long grl = unifi_aes128_gcm_decrypt(key, iv, aad, 40, gct, (size_t)gl, tag, &grt);
	CHECK(grl == (long)strlen(pt));
	CHECK(memcmp(grt, pt, (size_t)grl) == 0);
	free(grt);

	/* GCM rejects a tampered tag */
	uint8_t badtag[16];
	memcpy(badtag, tag, 16);
	badtag[0] ^= 0x01;
	uint8_t *bad = NULL;
	long br = unifi_aes128_gcm_decrypt(key, iv, aad, 40, gct, (size_t)gl, badtag, &bad);
	CHECK(br < 0);
	free(gct);

	/* Known-answer vectors captured from the reference OpenSSL implementation:
	 * these pin byte-for-byte interop with the controller's standard AES/GCM. */
	{
		uint8_t kk[16], kiv[16];
		for (int i = 0; i < 16; i++) {
			kk[i] = (uint8_t)i;
			kiv[i] = (uint8_t)(16 + i);
		}
		uint8_t md[16];
		unifi_md5("ubnt", 4, md);
		CHECK(hexeq(md, 16, "ba86f2bbe107c7c57eb5f2690775c712"));

		const char *kpt = "hello gcm world! second block..";  /* 31 bytes */
		size_t kn = strlen(kpt);

		uint8_t *kc = NULL;
		long kcl = unifi_aes128_cbc_encrypt(kk, kiv, (const uint8_t *)kpt, kn, &kc);
		CHECK(kcl == 32);
		CHECK(hexeq(kc, 32,
		      "477528731c72863d8b282024c844c4a5b5811586dc1a10541f8a2d0d68230de9"));
		free(kc);

		uint8_t ktag[16];
		uint8_t *kg = NULL;
		long kgl = unifi_aes128_gcm_encrypt(kk, kiv, (const uint8_t *)"aad-bytes", 9,
		                                    (const uint8_t *)kpt, kn, ktag, &kg);
		CHECK(kgl == 31);
		CHECK(hexeq(kg, 31,
		      "adfb9bda129243ebbb38b4edd3434bf6d58e45fc0268c3d8cbeae8f5286d5d"));
		CHECK(hexeq(ktag, 16, "db0dcfd10b44b3aa0d9fdb0f006170d9"));
		free(kg);
	}

	TEST_DONE("test_crypto");
}
