#include "unifi/inform.h"
#include "unifi/buf.h"

#include <stdlib.h>
#include <string.h>

#define FLAG_ENCRYPTED 0x01
#define FLAG_ZLIB      0x02
#define FLAG_GCM       0x08

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}
static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}
static uint32_t get32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);
}

static void header(uint8_t h[UNIFI_INFORM_HDR_LEN], const uint8_t mac[6],
                   uint16_t flags, const uint8_t iv[UNIFI_IV_LEN], uint32_t plen)
{
	memset(h, 0, UNIFI_INFORM_HDR_LEN);
	put32(h + 0, UNIFI_INFORM_MAGIC);
	put32(h + 4, 0);            /* version */
	memcpy(h + 8, mac, 6);
	put16(h + 14, flags);
	memcpy(h + 16, iv, UNIFI_IV_LEN);
	put32(h + 32, 1);           /* dataversion */
	put32(h + 36, plen);
}

long unifi_inform_encode(const uint8_t mac[6], const uint8_t *payload, size_t plen,
                         const uint8_t key[UNIFI_KEY_LEN], int gcm, uint8_t **out)
{
	uint8_t *comp = NULL;
	long clen = unifi_zlib_compress(payload, plen, &comp);
	if (clen < 0)
		return -1;

	uint8_t iv[UNIFI_IV_LEN];
	if (unifi_random(iv, UNIFI_IV_LEN) != 0) {
		free(comp);
		return -1;
	}

	unifi_buf f;
	unifi_buf_init(&f);
	long rv = -1;

	if (gcm) {
		uint8_t h[UNIFI_INFORM_HDR_LEN];
		header(h, mac, FLAG_ENCRYPTED | FLAG_ZLIB | FLAG_GCM, iv, (uint32_t)(clen + 16));
		uint8_t tag[UNIFI_TAG_LEN], *ct = NULL;
		long ctlen = unifi_aes128_gcm_encrypt(key, iv, h, UNIFI_INFORM_HDR_LEN,
		                                      comp, (size_t)clen, tag, &ct);
		if (ctlen >= 0) {
			unifi_buf_append(&f, h, UNIFI_INFORM_HDR_LEN);
			unifi_buf_append(&f, ct, (size_t)ctlen);
			unifi_buf_append(&f, tag, UNIFI_TAG_LEN);
			free(ct);
			rv = (long)f.len;
		}
	} else {
		uint8_t *ct = NULL;
		long ctlen = unifi_aes128_cbc_encrypt(key, iv, comp, (size_t)clen, &ct);
		if (ctlen >= 0) {
			uint8_t h[UNIFI_INFORM_HDR_LEN];
			header(h, mac, FLAG_ENCRYPTED | FLAG_ZLIB, iv, (uint32_t)ctlen);
			unifi_buf_append(&f, h, UNIFI_INFORM_HDR_LEN);
			unifi_buf_append(&f, ct, (size_t)ctlen);
			free(ct);
			rv = (long)f.len;
		}
	}

	free(comp);
	if (rv < 0) {
		unifi_buf_free(&f);
		return -1;
	}
	*out = f.data;   /* binary: hand over as-is, no NUL */
	return rv;
}

long unifi_inform_decode(const uint8_t *frame, size_t len,
                         const uint8_t key[UNIFI_KEY_LEN], uint8_t **out)
{
	if (len < UNIFI_INFORM_HDR_LEN || get32(frame) != UNIFI_INFORM_MAGIC)
		return -1;
	uint16_t flags = get16(frame + 14);
	const uint8_t *iv = frame + 16;
	uint32_t plen = get32(frame + 36);
	const uint8_t *body = frame + UNIFI_INFORM_HDR_LEN;
	if (plen > len - UNIFI_INFORM_HDR_LEN)
		return -1;

	uint8_t *comp = NULL;
	long complen = -1;

	if (flags & FLAG_GCM) {
		if (plen < UNIFI_TAG_LEN)
			return -1;
		size_t ctlen = plen - UNIFI_TAG_LEN;
		const uint8_t *tag = body + ctlen;
		complen = unifi_aes128_gcm_decrypt(key, iv, frame, UNIFI_INFORM_HDR_LEN,
		                                   body, ctlen, tag, &comp);
	} else if (flags & FLAG_ENCRYPTED) {
		complen = unifi_aes128_cbc_decrypt(key, iv, body, plen, &comp);
	} else {
		comp = malloc(plen ? plen : 1);
		if (!comp)
			return -1;
		memcpy(comp, body, plen);
		complen = (long)plen;
	}
	if (complen < 0)
		return -1;

	if (flags & FLAG_ZLIB) {
		long dl = unifi_zlib_decompress(comp, (size_t)complen, out);
		free(comp);
		return dl;
	}
	*out = comp;
	return complen;
}
