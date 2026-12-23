/* openssl_min.h - minimal forward declarations of the OpenSSL EVP + zlib subset
 * crypto.c uses.
 *
 * Declaring the symbols ourselves (rather than including the dev headers) lets
 * crypto.c compile and link against the device's OpenSSL 1.0.2 / zlib 1.2.7
 * without a cross sysroot that carries their headers, and against the host's
 * OpenSSL 3.x / zlib just the same - every symbol below is API-stable across
 * those versions and used only through opaque pointers. Internal to crypto.c;
 * nothing else in the library references OpenSSL. */
#ifndef UNIFI_OPENSSL_MIN_H
#define UNIFI_OPENSSL_MIN_H

#include <stddef.h>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st     EVP_CIPHER;

extern unsigned char *MD5(const unsigned char *d, size_t n, unsigned char *md);

extern EVP_CIPHER_CTX  *EVP_CIPHER_CTX_new(void);
extern void             EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *);
extern const EVP_CIPHER *EVP_aes_128_cbc(void);
extern const EVP_CIPHER *EVP_aes_128_gcm(void);
extern int EVP_EncryptInit_ex(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *,
                              const unsigned char *, const unsigned char *);
extern int EVP_EncryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *,
                             const unsigned char *, int);
extern int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *);
extern int EVP_DecryptInit_ex(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *,
                              const unsigned char *, const unsigned char *);
extern int EVP_DecryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *,
                             const unsigned char *, int);
extern int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *);
extern int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *, int, int, void *);
extern int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *, int);
extern int RAND_bytes(unsigned char *buf, int num);

#define EVP_CTRL_GCM_SET_IVLEN 0x9
#define EVP_CTRL_GCM_GET_TAG   0x10
#define EVP_CTRL_GCM_SET_TAG   0x11

extern int compress2(unsigned char *dest, unsigned long *destLen,
                     const unsigned char *source, unsigned long sourceLen, int level);
extern int uncompress(unsigned char *dest, unsigned long *destLen,
                      const unsigned char *source, unsigned long sourceLen);
extern unsigned long compressBound(unsigned long sourceLen);

#define Z_OK         0
#define Z_BUF_ERROR (-5)

#endif /* UNIFI_OPENSSL_MIN_H */
