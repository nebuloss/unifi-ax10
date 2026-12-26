/* unifi/command.h - execute controller client-control actions (Tier 2).
 *
 * The console's block / pause / "forget" and reconnect actions arrive over the
 * inform channel as a blocked-STA list or a one-shot cmd. These helpers enforce
 * them on the live radios through hostapd's control sockets (/var/run/hostapd):
 * a block is a per-VAP deny-ACL entry plus a deauth; a kick is a deauth. Every
 * MAC is validated to hex:colon before it reaches a shell. */
#pragma once

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

/* True if mac is exactly "aa:bb:cc:dd:ee:ff" (hex + colons) and so safe to pass
 * to the shell / hostapd_cli. */
int  unifi_mac_valid(const char *mac);

/* Block mac on every VAP: add it to the hostapd deny ACL and deauth it so an
 * already-associated client is kicked immediately. No-op on an invalid MAC. */
void unifi_cmd_block(unifi_platform *p, const char *const *vaps, int nvaps,
                     const char *mac);

/* Remove mac from every VAP's deny ACL (unblock / resume). */
void unifi_cmd_unblock(unifi_platform *p, const char *const *vaps, int nvaps,
                       const char *mac);

/* One-shot deauth of mac from every VAP (the console's "reconnect"). */
void unifi_cmd_kick(unifi_platform *p, const char *const *vaps, int nvaps,
                    const char *mac);

#ifdef __cplusplus
}
#endif
