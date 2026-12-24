/* unifi/crypto.h - crypto + zlib primitives used by the inform protocol.
 *
 * Backed by the platform's OpenSSL (EVP) and zlib. Only the subset that is
 * stable across OpenSSL 1.0.2 (device) and 3.x (host) is used, so the same
 * object links against either. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UNIFI_KEY_LEN 16
#define UNIFI_IV_LEN  16
#define UNIFI_TAG_LEN 16

void unifi_md5(const void *data, size_t n, uint8_t out[16]);
void unifi_default_key(uint8_t out[UNIFI_KEY_LEN]);                    /* MD5("ubnt") */
int  unifi_key_from_hex(const char *hex, uint8_t out[UNIFI_KEY_LEN]);  /* 0 on success */
int  unifi_random(void *buf, size_t n);                               /* 0 on success */

/* zlib: return output length (malloc'd via *out), or -1 on failure. */
long unifi_zlib_compress(const uint8_t *src, size_t n, uint8_t **out);
long unifi_zlib_decompress(const uint8_t *src, size_t n, uint8_t **out);

/* AES-128: return output length (malloc'd via *out), or -1 on failure.
 * GCM uses UniFi's non-standard 16-byte IV and authenticates the given AAD. */
long unifi_aes128_cbc_encrypt(const uint8_t key[UNIFI_KEY_LEN], const uint8_t iv[UNIFI_IV_LEN],
                              const uint8_t *in, size_t n, uint8_t **out);
long unifi_aes128_cbc_decrypt(const uint8_t key[UNIFI_KEY_LEN], const uint8_t iv[UNIFI_IV_LEN],
                              const uint8_t *in, size_t n, uint8_t **out);
long unifi_aes128_gcm_encrypt(const uint8_t key[UNIFI_KEY_LEN], const uint8_t iv[UNIFI_IV_LEN],
                              const uint8_t *aad, size_t aad_n,
                              const uint8_t *in, size_t n,
                              uint8_t tag[UNIFI_TAG_LEN], uint8_t **out);
long unifi_aes128_gcm_decrypt(const uint8_t key[UNIFI_KEY_LEN], const uint8_t iv[UNIFI_IV_LEN],
                              const uint8_t *aad, size_t aad_n,
                              const uint8_t *in, size_t n,
                              const uint8_t tag[UNIFI_TAG_LEN], uint8_t **out);

#ifdef __cplusplus
}
#endif
