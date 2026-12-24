/* unifi/agent.h - the device agent: the run loop tying it all together.
 *
 * Resolves identity (MAC/IP) via the platform, optionally applies a bootstrap
 * config at startup, then loops: UBNT discovery broadcast (optional), one
 * inform, and - when the pushed config changes - revert the old plan and apply
 * the new one. Persists the adopt key and pushed config to the given paths. */
#pragma once

#include <stdint.h>
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct unifi_agent unifi_agent;

typedef struct {
	/* Identity. If mac is all-zero / ip is 0 they are read from mac_iface. */
	uint8_t     mac[6];
	uint32_t    ip;              /* network byte order */
	const char *mac_iface;       /* default "eth0" (device: pass "br-lan") */
	const char *hostname;
	const char *model;
	const char *version;
	const char *url;             /* inform URL */
	const char *authkey_hex;     /* stored adopt key, or NULL for pre-adopt */

	/* Behaviour. */
	int every_sec;               /* inform interval, seconds (0 = no delay) */
	int iterations;              /* 0 = forever */
	int broadcast;               /* also send UBNT discovery */
	int apply;                   /* apply pushed configs */
	int adopt_port;              /* advertised in discovery (default 22) */

	/* Persistence hooks (file paths; NULL skips). */
	const char *bootstrap_cfg;   /* apply this stored cfg at startup */
	const char *applied_cfg_seed;/* treat this cfg as already applied */
	const char *dump_cfg;        /* write each pushed cfg here */
	const char *save_authkey;    /* persist the adopt key here on adoption */
} unifi_agent_opts;

unifi_agent *unifi_agent_new(const unifi_agent_opts *o, unifi_platform *p);
int          unifi_agent_run(unifi_agent *a);   /* returns 0 on clean exit */
void         unifi_agent_free(unifi_agent *a);

#ifdef __cplusplus
}
#endif
