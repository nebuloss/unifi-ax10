/* unifi/apply.h - actuate (or revert) a plan through a platform HAL.
 *
 * Builds the shell commands and hostapd.conf files for a plan and runs them via
 * the platform: 802.1q subifs, a bridge per VLAN, one hostapd per radio, then
 * `wl bss up` (with retries) for the extra BSS children. On the real platform
 * these change the device; on the simulator they are recorded. */
#ifndef UNIFI_APPLY_H
#define UNIFI_APPLY_H

#include "plan.h"
#include "platform.h"

void unifi_apply(unifi_platform *p, const unifi_plan *plan);
void unifi_revert(unifi_platform *p, const unifi_plan *plan);

#endif /* UNIFI_APPLY_H */
