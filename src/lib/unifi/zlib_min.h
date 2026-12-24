/* zlib_min.h - minimal forward declarations of the zlib subset crypto.c uses.
 *
 * Declaring these ourselves (instead of including zlib.h) lets crypto.c compile
 * and link against the device's zlib 1.2.7 and the host's zlib alike, without a
 * cross sysroot that carries zlib's headers. Every symbol is API-stable across
 * those versions. Internal to crypto.c. */
#ifndef UNIFI_ZLIB_MIN_H
#define UNIFI_ZLIB_MIN_H

#include <stddef.h>

extern int compress2(unsigned char *dest, unsigned long *destLen,
                     const unsigned char *source, unsigned long sourceLen, int level);
extern int uncompress(unsigned char *dest, unsigned long *destLen,
                      const unsigned char *source, unsigned long sourceLen);
extern unsigned long compressBound(unsigned long sourceLen);

#define Z_OK         0
#define Z_BUF_ERROR (-5)

#endif /* UNIFI_ZLIB_MIN_H */
