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
	uint32_t    ip;            /* network byte order; initial/fallback value */
	const char *mac_iface;     /* if set, re-read the IP from this iface each
	                              inform (keeps the reported IP live); NULL to
	                              report `ip` unchanged */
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

/* --- controller client-control, folded from inform replies (Tier 2) -------- */

/* The desired blocked-station list (newline-separated MACs) the controller last
 * pushed, or NULL if none. Owned by the client. */
const char *unifi_client_blocked_sta(const unifi_client *c);

/* If a one-shot client command (kick-sta / block-sta / unblock-sta) is pending,
 * copy its name and MAC out, clear it, and return 1; else return 0. */
int unifi_client_take_command(unifi_client *c, char *cmd, size_t cmdsz,
                              char *mac, size_t macsz);

/* 1 if the controller asked the AP to locate (blink), else 0. */
int unifi_client_locating(const unifi_client *c);

/* If the controller asked the AP to reboot (the console's "Restart"), return 1
 * and clear the request; else 0. The agent performs the actual reboot. */
int unifi_client_take_reboot(unifi_client *c);

#ifdef __cplusplus
}
#endif
