/* unifi/inform.h - TNBU inform frame (40-byte header + zlib + AES-128). */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UNIFI_INFORM_MAGIC   0x544E4255u  /* "TNBU" */
#define UNIFI_INFORM_HDR_LEN 40

/* Encode a payload into a wire frame: zlib-compress, then AES-128 CBC (PKCS7)
 * or GCM (16-byte IV, header as AAD, tag appended). The random IV is generated
 * internally. Returns the frame length (malloc'd via *out), or -1. */
long unifi_inform_encode(const uint8_t mac[6], const uint8_t *payload, size_t n,
                         const uint8_t key[UNIFI_KEY_LEN], int gcm, uint8_t **out);

/* Decode a wire frame: verify magic, decrypt (CBC or GCM per the header flags),
 * inflate. Returns the plaintext length (malloc'd via *out), or -1. */
long unifi_inform_decode(const uint8_t *frame, size_t n,
                         const uint8_t key[UNIFI_KEY_LEN], uint8_t **out);

#ifdef __cplusplus
}
#endif
