/* unifi/apply.h - actuate (or revert) a plan through a platform HAL.
 *
 * Builds the shell commands and hostapd.conf files for a plan and runs them via
 * the platform: 802.1q subifs, a bridge per VLAN, one hostapd per radio, then
 * `wl bss up` (with retries) for the extra BSS children. On the real platform
 * these change the device; on the simulator they are recorded. */
#pragma once

#include "plan.h"
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

void unifi_apply(unifi_platform *p, const unifi_plan *plan);
void unifi_revert(unifi_platform *p, const unifi_plan *plan);

#ifdef __cplusplus
}
#endif
