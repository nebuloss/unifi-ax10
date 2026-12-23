/* unifi/discovery.h - UBNT L2 discovery packet (UDP 10001). */
#ifndef UNIFI_DISCOVERY_H
#define UNIFI_DISCOVERY_H

#include <stddef.h>
#include <stdint.h>

#define UNIFI_DISCOVERY_PORT 10001

typedef struct {
	uint8_t     mac[6];
	uint32_t    ip;          /* network byte order */
	const char *hostname;
	const char *model;
	const char *version;
	uint32_t    uptime;
	uint32_t    seq;
	int         adopt_port;
} unifi_disc_info;

/* Build a UBNT discovery packet (4-byte preamble + TLVs). Returns the packet
 * length (malloc'd via *out), or -1. */
long unifi_discovery_build(const unifi_disc_info *info, uint8_t **out);

#endif /* UNIFI_DISCOVERY_H */
