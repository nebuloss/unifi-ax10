/* unifi/client.h - the inform session object.
 *
 * Owns the protocol state of one device<->controller relationship: the AES key,
 * whether the controller speaks GCM, the adopted flag, the echoed cfgversion,
 * and the last pushed system_cfg. It performs inform round-trips over a
 * platform HAL and folds the reply into its state. The higher-level agent
 * decides what to do with a pushed config. */
#pragma once

#include <stdint.h>
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct unifi_client unifi_client;

typedef struct {
	uint8_t     mac[6];
	uint32_t    ip;            /* network byte order */
	const char *hostname;
	const char *model;
	const char *version;
	const char *url;           /* inform URL */
	const char *authkey_hex;   /* stored adopt key, or NULL for the default key */
} unifi_client_opts;

unifi_client *unifi_client_new(const unifi_client_opts *o);
void          unifi_client_free(unifi_client *c);

/* One inform round-trip. Returns the HTTP status, or -1 on transport/encode
 * error. On a 200 reply the key/gcm/adopted/cfgversion are updated and the
 * pushed system_cfg (if any) is captured. */
int unifi_client_inform(unifi_client *c, unifi_platform *p, uint32_t uptime);

/* Post-inform accessors (all owned by the client). */
const char *unifi_client_system_cfg(const unifi_client *c);  /* pushed cfg, or NULL */
int         unifi_client_adopted(const unifi_client *c);
int         unifi_client_gcm(const unifi_client *c);
const char *unifi_client_authkey_hex(const unifi_client *c); /* NULL until adopted */

/* Seed the "last pushed config" from a locally-known config (e.g. the agent's
 * applied-cfg), so client reporting (vap_table) works before the controller
 * re-pushes system_cfg. A later controller push overrides it. */
void unifi_client_set_system_cfg(unifi_client *c, const char *cfg);

#ifdef __cplusplus
}
#endif
