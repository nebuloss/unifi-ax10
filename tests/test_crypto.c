#include "unifi/crypto.h"
#include "test_util.h"

#include <string.h>
#include <stdlib.h>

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

	TEST_DONE("test_crypto");
}
